# Packaging lifecycle — Debian clean install/upgrade/uninstall (2026-12-31)

Scope: Linux server `.deb` lifecycle in a disposable Debian bookworm container,
using the **genuine published `v4.3.0` packages** downloaded from GitHub
Releases and new `5.0.0` packages rebuilt from this tree. Raw log:
`raw/packaging-lifecycle-2026-12-31/lifecycle.txt`.

## Command

```bash
# published old packages (checksums verified)
gh release download v4.3.0 -D .tmp/packaging-old-4.3.0 \
  -p "aegis_4.3.0_amd64.deb" -p "aegis_4.3.0_amd64.deb.sha256" \
  -p "kraken_4.3.0_amd64.deb" -p "kraken_4.3.0_amd64.deb.sha256" \
  -p "aegis-agent_4.3.0_amd64.deb" -p "aegis-agent_4.3.0_amd64.deb.sha256"

# new 5.0.0 packages from this tree (disposable Debian container)
WINPWD=$(pwd -W)
docker run --rm -v "$WINPWD:/src" -v "$WINPWD/.tmp/packaging-new-5.0.0:/out" \
  debian:bookworm-slim bash -lc '
    apt-get update -qq && apt-get install -y -qq dpkg-dev >/dev/null
    cd /src
    VERSION=5.0.0 SIGNING_MODE=unsigned OUT_DIR=/out ./scripts/build-server-deb.sh
    VERSION=5.0.0 SKIP_SIGN=1 AGENT_BIN=/src/.tmp/packaging/aegis-agent-linux \
      OUT_DIR=/out ./scripts/build-deb.sh'

# clean rootfs lifecycle with stub systemctl/docker
docker run --rm \
  -v "$WINPWD/.tmp/packaging-old-4.3.0:/oldpkgs:ro" \
  -v "$WINPWD/.tmp/packaging-new-5.0.0:/newpkgs:ro" \
  -v "$WINPWD/scripts/tests/linux_package_lifecycle.sh:/lifecycle.sh:ro" \
  -e OLD_PKGS=/oldpkgs -e NEW_PKGS=/newpkgs debian:bookworm-slim \
  bash -lc 'tr -d "\r" < /lifecycle.sh > /tmp/lifecycle.sh && bash /tmp/lifecycle.sh'
```

The 5.0.0 artifacts were rebuilt with `SIGNING_MODE=unsigned`/`SKIP_SIGN=1`
for lifecycle testing; they are **not** signed release artifacts.

## Defect found and fixed

First run failed installing `kraken_5.0.0_amd64.deb` over `aegis 5.0.0`:
`trying to overwrite '/usr/local/lib/aegis/offline-runtime.sh', which is also in
package aegis 5.0.0`.

Both packages shipped the same offline helper path. Fix: `aegis` ships
`/usr/local/lib/aegis/aegis-offline-runtime.sh`, `kraken` ships
`/usr/local/lib/aegis/kraken-offline-runtime.sh`; each build script sources its
own copy and `monitoring-up.sh` selects the installed helper. Packaging contract
tests and the offline CI grep were updated. `scripts/tests/test_server_packaging.py`:
17 passed.

## Result after fix

`scripts/tests/linux_package_lifecycle.sh` in fresh `debian:bookworm-slim`:
**98 checks, 0 failed, exit 0**.

Covered: install published `aegis/kraken/aegis-agent 4.3.0`; preserve env,
secrets, sentinels and state files; upgrade to `5.0.0`; suite install/wiring
(SSO, ingest, monitoring, join idempotence); remove and purge; operator env files
kept; unit enable/start requests recorded through stubs.

Artifact checksums (SHA-256):

| Package | SHA-256 |
|---|---|
| `aegis_4.3.0_amd64.deb` (published) | `0de553bc52e9cd6e0d8f4628a7a6860f4864e004902c1d15b1a2078ad00d0ed4` |
| `kraken_4.3.0_amd64.deb` (published) | `41c33fb9a7d24dab92b2a1ff15b7287db289f12c3bf4e2e9e78c52aa9361bcdf` |
| `aegis-agent_4.3.0_amd64.deb` (published) | `9399cd02da01c020d4cd951439268dac86217afe6149faae68bbf2ded49f02d8` |
| `aegis_5.0.0_amd64.deb` (rebuilt, unsigned) | `5142e40cd8ad0b448c6803ac094fdb9f0c4be3c94385b36a53c145849ec46ae0` |
| `kraken_5.0.0_amd64.deb` (rebuilt, unsigned) | `a669cbcc4d0ea7e4a88d31b2ae505fc2b15e47229fa51116c11475e4d7baaa9c` |
| `aegis-suite_5.0.0_all.deb` (rebuilt, unsigned) | `da3c4f008193fc0226047c11badf21f6d6bea7c3d80417845d51dd4a0fd31bde` |
| `aegis-agent_5.0.0_amd64.deb` (rebuilt, unsigned) | `af34e149242bab99af3aaa0037c06dedd8eaaf530380f9102c8efae7885a7b4d` |

## Limits / not executed

- Clean **rootfs container** with stubbed `systemctl`/`docker`; not a real
  systemd/Docker first boot/reboot on a fresh VM.
- New packages unsigned; production signing/public trust open (§0/§2).
- Not executed: Windows MSI clean install/uninstall/upgrade (elevated host),
  RPM install/uninstall, OpenWrt ipk devices, offline OCI `docker load` host,
  packaged Kraken policy dry-run/backup window, hosted CI packaging jobs.
- Genuine published `v4.3.0` assets were used; no old package was hand-built.
