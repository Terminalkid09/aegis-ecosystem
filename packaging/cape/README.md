# Aegis CAPEv2 bundle

This is the **separate, optional** CAPEv2 integration bundle for Kraken. It is
not part of the Aegis, Kraken or Aegis Suite packages and bundles, and it does
**not** include a Windows ISO or a ready-made KVM host. CAPEv2 runs on its own
dedicated KVM host; the bundle contains the files that validate the API and
attach that host to an installed Kraken server.

## What is inside

- `install.sh`: one-step attach on the Kraken server (`CAPE_URL=...`).
- `attach-kraken.sh`: idempotently updates `/etc/aegis/kraken.env`; supports
  `--disable` and `--no-restart`.
- `preflight.sh`: checks from the Kraken server that the CAPEv2 API is reachable
  and whether the configured token is accepted.
- `cape.env.example`: the Kraken environment keys written by the helper.
- `KRAKEN_DETONATION.md`: CAPEv2 setup, API permissions, report mapping and
  security limits.

## Install on the CAPEv2 host (manual, outside this bundle)

1. Prepare a dedicated KVM host and a clean Windows 10/11 guest with a clean
   snapshot (see `KRAKEN_DETONATION.md` and CAPEv2 documentation).
2. Install CAPEv2, enable the APIv2 endpoints listed in
   `KRAKEN_DETONATION.md`, and set the API auth token/permissions.
3. Keep the host isolated from production; do not expose CAPE to the Internet.

No ISO, VM image or CAPEv2 installer is shipped in this bundle because those are
site-specific and large. `scripts/build-cape-bundle.sh` builds
`dist/aegis-cape-<version>.tar.gz` (+ `.sha256`) containing only these files.

## Attach to Kraken

On the server that already runs Kraken or Aegis Suite:

```bash
tar -xzf aegis-cape-5.0.0.tar.gz
cd aegis-cape-5.0.0
sudo CAPE_URL=http://192.168.122.1:8000 \
     CAPE_API_TOKEN='<token>' \
     CAPE_MACHINE=win11 \
     ./install.sh
```

`CAPE_URL` must be reachable from the Kraken container (not only from the
host). For a lab where CAPEv2 runs on the host at `127.0.0.1`, use the host
gateway address reachable from Docker, or add a host mapping in the Kraken
Compose override. The helper checks the URL from the current network namespace;
if the preflight fails because the address is only reachable from the container,
verify the route first.

The helper writes:

```dotenv
KRAKEN_DETONATION_ENABLED=true
KRAKEN_DETONATION_PROVIDER=cape
KRAKEN_CAPE_URL=http://192.168.122.1:8000
KRAKEN_CAPE_API_TOKEN=<token>
KRAKEN_CAPE_MACHINE=win11
KRAKEN_CAPE_POLL_INTERVAL_S=5
KRAKEN_DETONATION_TIMEOUT_S=120
```

and restarts Kraken via `aegisctl restart kraken` when run as root on a
systemd host. Use `--no-restart` to only update the env file. `--disable`
turns detonation off while keeping the saved CAPE settings.

## Security

- Never put `CAPE_API_TOKEN` in command history or logs; prefer
  `read -r CAPE_API_TOKEN` / environment from a root-only file. The helper does
  not print the token value.
- `CAPE_URL` should use an internal network or VPN; do not publish the API.
- Keep `/etc/aegis/kraken.env` mode `0600` owned by root.
- Detonation results are untrusted input: Kraken normalizes and bounds the
  report as described in `KRAKEN_DETONATION.md`.
