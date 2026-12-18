# Syslog ingest works end to end and is rate-limited per source

date: 2026-12-18
commit: working tree on `5.0/w3-closure` (PR #50; SHA recorded at commit)
image tag: local `aegis-brain` + host `.venv315` for the listener check
host: Windows 11 dev host, loopback UDP 127.0.0.1, single process
command: `.venv315/Scripts/python.exe .tmp/live_syslog_udp.py` and
`cd aegis-brain && env -u AEGIS_ENROLL_TOKEN_FILE ../.venv315/Scripts/python.exe -m pytest tests/test_syslog_server.py -q`
raw output: `.tmp/live_syslog_udp.py` output captured below (ignored tool path;
copy into `raw/` when a stable log path is chosen)
result: 10 UDP datagrams sent, per-source limit 3/min: received 10, queued 3,
`rate_limited` 7, `dropped` 7; listener returned PASS. Unit suite: 19 passed,
1 skipped (the skipped test needs real Redis).
Ephemeral compose stack `aegis-w3` (2026-12-18, `SYSLOG_RATE_LIMIT_PER_MIN=5`,
UDP 127.0.0.1:15514): 20 UDP datagrams sent from loopback, stored_delta=5,
15 dropped (`raw/w3-live-redteam-2026-12-18.txt`). `rate_limited` is counted
by the listener; storage delta is the API/DB-visible effect used by the live
probe.
does not prove: Windows/Linux parity of the socket binding under production
TLS/Caddy, nor multi-host throughput. It proves the single-source flood cannot
fill the queue past its per-source budget on both the host listener and the
ephemeral compose stack.

## Raw output (loopback UDP)

```
sent=10 received=10 queued=3 rate_limited=7 dropped=7
PASS
```

The test uses `SYSLOG_RATE_LIMIT_PER_MIN=3` and a bounded queue so the excess
is counted in `rate_limited` and `dropped` instead of evicting other senders.
The compose-stack run uses the same token-bucket path with
`SYSLOG_RATE_LIMIT_PER_MIN=5`: 20 datagrams → 5 stored, 15 rate-limited; raw
output in `raw/w3-live-redteam-2026-12-18.txt`.
