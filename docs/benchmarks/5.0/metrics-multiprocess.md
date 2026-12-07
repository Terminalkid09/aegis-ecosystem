# /metrics is correct with 4 workers: N requests add exactly N

date: 2026-11-30
commit: the commit that adds this file on `5.0/w0-evidence` (measured before it)
image tag: `aegis-aegis-brain:latest` built from this tree
host: Windows 11 + Docker Desktop (WSL2), 4 vCPU; container limited to 1 GB and 1.0 CPU; `BRAIN_WORKERS=4`

command:
```bash
BRAIN_WORKERS=4 docker compose -p aegis up -d --build aegis-brain
curl -s localhost:8000/health/live
# probe: 20 requests serial, then 200 concurrent (10 threads) to a path no other
# client uses, counting the delta of aegis_http_requests_total for that series
docker exec aegis-brain sh -c 'ls -1 /tmp/prometheus | wc -l'
```
raw output: `docs/benchmarks/5.0/raw/metrics-probe.json`

result:
- 20 serial requests → `aegis_http_requests_total{method="GET",path="/zzprobe",status="404"}` **+20**
- 200 concurrent requests → **+200**
- two consecutive scrapes return the same 7-family set (12 before the probe series existed, identical both times)
- `PROMETHEUS_MULTIPROC_DIR` (`/tmp/prometheus`) holds one shard per worker; the entrypoint empties it on every boot
- `uvicorn ... --workers 4` confirmed from `docker inspect .Config.Cmd`
- the sentinel `# no metrics yet` is absent under load

does not prove: the ingest p95 (that is `baseline.md`), nor that `aegis_sensor_state`
reads 1 on a live sensor with 4 workers — the writer is on the agent heartbeat
path and this run had no enrolled agent heartbeat; the aggregation rule that
makes it 1 instead of 2 is covered by `tests/test_metrics_multiworker.py`,
which runs two real child processes and asserts the value, not the sum.

## The defect this run found in its own first implementation

The first multiprocess implementation registered each family in the same
`CollectorRegistry` that holds `MultiProcessCollector`. The exposition then
contained the mmap sum **plus** the in-process value of whichever worker served
the scrape, so the same series moved up and down between two consecutive
scrapes: 20 serial requests measured `+43`, 200 concurrent requests `-4`. A
counter that goes down is not a Prometheus counter.

Fix: in multiprocess mode the registry contains only the collector, and the
family is registered directly only when `PROMETHEUS_MULTIPROC_DIR` is unset
(the single-process mode used by the tests). The numbers above are the
re-measurement after that change, on a rebuilt image.

## Changing what a series means

`aegis_queue_depth` had two writers with two meanings: a real Redis depth and a
per-request accepted count in the ingest path. The ingest line is now
`aegis_events_accepted_total{agent}` (a counter, which is what it always was),
and `aegis_queue_depth{agent,stage}` keeps only the Redis depth. That is a
`Changed` entry in the changelog, not a bug fix: a dashboard that charted the
ingest line as a depth was charting the wrong thing.
