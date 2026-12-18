# Seven-day soak without sampling gaps — RC release gate

date: not started
commit: to be frozen RC
image tag: to be frozen RC digest
host: dedicated host with `scripts/soak_7d.py` and gap detection
command: `python scripts/soak_7d.py --duration-days 7 --out docs/benchmarks/5.0/raw/soak-7d.json`
raw output: not produced
result: **not executed** — wall clock has not started. The formal soak runs on
the frozen 5.0.0 RC in Wave 9 after code freeze; it is never compressed or
simulated by a short run.
does not prove: nothing yet. Missing inputs: frozen RC commit/image and a
dedicated host with no deployments during the seven days. Continuous
regression soak (`scripts/pilot_soak.py`) and the short gate dispatches are
separate evidence and do not replace this file.
