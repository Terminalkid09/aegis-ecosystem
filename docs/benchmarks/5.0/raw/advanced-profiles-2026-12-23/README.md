# Advanced profiles evidence — 2026-12-23

Raw outputs for `docs/benchmarks/5.0/advanced-profiles.md` and `docs/AIRGAPPED_TACTICAL.md`,
recorded on the lab Windows/Docker Desktop host (branch
`5.0/integration-w3-w4`).

| File | What it records |
|---|---|
| `airgap.txt` | Offline image archive verification, internal-only Compose stack, blocked egress from Brain, local UI/Time Machine Playwright check |
| `aegis-airgap-images.tar.gz.sha256` | SHA-256 of the 4-image offline archive used in the drill |
| `aegis-airgap-images.tar.gz.images.txt` | Image IDs and references in the archive |
| `tactical.txt` | Tactical stack: Brain stop, agent alive with non-empty spool, Brain restart, replay count |
| `time-machine-w3.png` | Live w3 Time Machine screenshot (real database, 5 passing Playwright checks) |
| `airgap-time-machine.png` | Time Machine rendered from the offline stack (fresh database, 0 events) |

The 393,230,022-byte gzipped image archive itself is not committed; it stays in
the ignored `.tmp/profiles/` workspace and is reproducible with
`deploy/airgap/offline-images.sh save`. No secret, token, password or key is
included in these files.
