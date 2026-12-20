# LANL cyber1 — verified full download and auth UEBA corpus (2026-12-20)

Dataset: LANL Comprehensive Multi-Source Cyber-Security Events (`cyber1`),
DOI 10.17021/1179829, licence CC0. The five source archives were downloaded
outside the git tree into `.tmp/lanl-cyber1/` and verified with
`sha256sum -c SHA256SUMS.txt` (`verify.log`, all five OK):

| File | Size | SHA-256 (official SUMS) |
|---|---|---|
| `redteam.txt.gz` | 4.8 KiB | `606635837c684ad11e464075ecf97bc5df325ff7d7f64614d2d8c8af18051669` |
| `dns.txt.gz` | 177 MiB | `3e1cb718baa6be7af7bd376324285be45d99ee2563d22bc4abf023572120cab9` |
| `flows.txt.gz` | 1.1 GiB | `60e0cfeae74f820e7dad42a06291941bd329b547439f12705435927278082f98` |
| `proc.txt.gz` | 2.2 GiB | `af82f47ebf3ffc6dc392a01f890caa6157a5c7581a2cf0b1821801347f293ae4` |
| `auth.txt.gz` | 7.2 GiB | `9c6b0cc261b0edd19324f6fd1839743224938a7f644ed202ca70bd70a89bf672` |

Redteam labels: 749 rows, 715 unique `(time, user, src_host, dst_host)` tuples.
The complete auth archive was scanned once (`auth-scan.log`: 1,051,430,459
lines) selecting every exact redteam tuple and a deterministic benign sample
(every 50,000th non-redteam line). Result in `auth-selected.tsv`:
702 exact redteam rows (701 `Success` + 1 `Fail`, all `LogOn`) and 21,028
benign sample rows. The tuple `2552687,U9263@DOM1,C17693,C828` occurs twice,
once `Success` and once `Fail`; the mapper keeps the one malicious `Success`
event. 14 unique redteam tuples (47 rows) have no matching auth row and are
absent from the corpus (701 matched unique tuples + 14 missing = 715).

Mapping to Aegis UEBA JSONL (`scripts/map_lanl_to_ueba.py --source auth
--tagged`) keeps only `LogOn` + `Success` + non-ANONYMOUS identities:
- rows: 9,679 (8,978 benign sample, 701 malicious)
- hosts: 1,585; users: 5,719; degraded identity rows: 0
- anchor: 2015-01-01T00:00:00Z
- corpus SHA-256: `0189970fea6812c6baf1ed0c2628689985416deae056b51ae6ee313957b913c6`
- `lanl-auth-ueba.manifest.json` records provenance and input SHA-256.

## Evaluation result (diagnostic baseline, not a production detection rate)

`scripts/eval_ueba_corpus.py --corpus-kind public-dataset --min-samples 3
--threshold 3.5 --cold-start-events 0` (`lanl-auth-eval.json`):

| Metric | Value |
|---|---|
| TP / FP / FN | 108 / 821 / 593 |
| Precision | 11.63% |
| Recall | 15.41% |
| F1 | 13.25% |
| Events that raised at least one alert | 929 |

Limits that must be stated with this number:
- Only `AUTH_LOGON` events are mapped; the engine evaluates the login-hour
  signal, not process/flow/DNS signals (those need separate proc/flows/dns
  corpora and window labels).
- Benign rows are a 1:50,000 sample, so each benign and redteam user has far
  fewer than the production `min_samples=20` history. The run deliberately
  lowers `min_samples` to 3 to produce any baseline; this is not the
  production configuration.
- Non-redteam sampled auth rows are treated as benign; this is a sampled
  pseudo-negative set, not a certified negative set. 14 redteam tuples have no
  matching auth row.
- Results are a public-dataset replay in memory; no production claim.

## Full multi-source corpus (auth + proc + flows + dns)

The auth-only corpus above is superseded for coverage by
[`full/README.md`](full/README.md): all four sources plus `redteam.txt.gz`
were selected (derived labels for proc/flows/dns, declared in the manifest),
merged into 20,889 rows (19,165 benign, 1,724 malicious) with SHA-256
`6c3bbdc42191427eee3a1ebec9f7475ee215fe05bbb8f6182bf90f2a4d0f1b3d`.
Diagnostic replay: TP 119, FP 5,445, FN 1,605, precision 2.14%, recall 6.90%,
F1 3.27%; not a production detection rate (derived labels, 1:50,000 benign
sample). The auth baseline below remains the official row-level label subset.

## Reproduction (auth baseline)

```bash
gzip -dc .tmp/lanl-cyber1/auth.txt.gz \
  | awk -F, -f docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/redteam_map.awk \
  > auth-selected.tsv
python scripts/map_lanl_to_ueba.py --source auth --tagged \
  --input auth-selected.tsv --redteam redteam.txt.gz \
  --out lanl-auth-ueba.jsonl --manifest lanl-auth-ueba.manifest.json
python scripts/eval_ueba_corpus.py --corpus lanl-auth-ueba.jsonl \
  --report lanl-auth-eval.json --corpus-kind public-dataset \
  --min-samples 3 --threshold 3.5 --cold-start-events 0
```
