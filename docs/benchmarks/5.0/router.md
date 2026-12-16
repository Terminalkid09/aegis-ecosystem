# Router profile (WS-G G7) — build evidence, not executed on hardware

date: 2026-12-13
branch: 5.0/ws-s-schema

**Not executed on hardware.** No OpenWrt device exists in this lab. This
file records what was built and measured on the build host, and names
exactly what remains unproven. Per the brief, a router agent claims
nothing beyond this file until a device transcript exists.

## Builds (one commit, CGO_ENABLED=0, -trimpath -s -w)

| Target | Bytes | Role |
|---|---|---|
| linux/amd64 | 8 626 336 | x86_64 routers / lab VM |
| linux/arm64 | 7 995 552 | aarch64 routers (B1 matrix) |
| linux/arm (armv7) | 8 519 840 | armv7 routers (B1 matrix) |
| linux/mipsle | 9 568 447 | mipsel routers — **built** (B1), executed only where a device exists |

All four cross-compile from this tree with no cgo and no external
library (`go build ./cmd/aegis-agent`, exit 0 each). Windows amd64
(8 706 560 B) and darwin amd64/arm64 (8 557 168 / 8 015 090 B) also
build from the same commit (G8 matrix); darwin is build-only (OQ5).

## OpenWrt packages

`scripts/build-opkg.sh` now builds per-architecture packages
(`GOARCH=amd64|arm64|mipsle`, default amd64; mipsle only when set
explicitly for a device that exists):

- `aegis-agent_4.3.0_x86_64.ipk` sha256 `16c340e1ef77aa463aea00657d3d86ab1763ea387a290228feb82821d2c1838d`
- `aegis-agent_4.3.0_aarch64.ipk` sha256 `ebaf80e698ee72ac3ab24da6d35d7d8b1f2f0718beec9932dc3e3fa6da7dd8db`

(both produced by the script itself in WSL2; the pre-existing
root-owned `dist/` x86_64 ipk from November was not overwritten.)
The procd service respawns (3600/5/5), starts after network (START=95),
keeps the enrollment token outside the package
(`/etc/aegis-agent/enroll.token`, mode 0600), and carries no
FIM/ETW/YARA/actions on the router profile.

## Declared budgets on this profile

- Spool: **8 MiB** default for `--profile router`
  (`AEGIS_SPOOL_MAX_MB` overrides explicitly) — flash wear budget.
  If the device has no writable persistent storage the spool lives
  under the agent home as configured; loss on reboot in the RAM-only
  case is the documented consequence of that deployment choice, and
  the outbox counters (`outbox_corrupted` quarantines included) say
  so in the heartbeat sensor payload either way.
- Flows: WS-R module with the router table cap (**2 048** concurrent,
  200 new flows/s ceiling, R0 §3 sampling). A build without a working
  source reports its real `flow_sensor` (`proc` fallback included) in
  `-check` and in the heartbeat — never a silent zero.
- Offline: same G6 spool behaviour as every profile (one outbox, one
  spool), replay on reconnect, counted drops at the 8 MiB cap.
- Enforcement: nftables applier compiled in; without root/CAP_NET_ADMIN
  the device reports `pending`/`failed` honestly (R7 notes).

## Not proven (needs the named device)

Boot + enroll on OpenWrt hardware, transit-flow emission across the
router's interfaces, 24 h RSS/flash-write measurement, procd respawn
after SIGKILL on-device. Kill criterion 5 applies: until a device
transcript exists this profile is **lab scope**, and `-check` on each
architecture says exactly which capabilities are on.
