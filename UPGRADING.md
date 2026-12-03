# Upgrading to Aegis Ecosystem 4.3.0

This is the upgrade guide for the **4.3.0 release**. There is no `4.3.0-rc1`
tag and no separate release-candidate cut: the release is cut directly as
`v4.3.0` after the live gates are green.

The 4.3.0 release ships **only** the unified Go agent runtime for controlled
pilots. Guard Java and NodeTrace Python remain in the source tree for 4.2.1
compatibility, but they are not in the 4.3 bundle and are not offered by the
4.3 deployment UI. Rolling back those legacy agents is **not** part of 4.3.0;
the supported rollback boundary is the server stack.

## Before upgrading

1. Take an encrypted backup and verify its restore on a disposable database.
2. Export the current `.env` (or secret store) and compare it with the new
   `.env.example`.
3. Keep the previous image digests and the previous tag.
4. Do not run the migration against a database you have not backed up.

## Changes that require action

### Brain and database

- Brain reports version `4.3.0` and applies every pending Alembic revision on
  startup.
- The server upgrade path was exercised from the running 4.2.1 database into a
  fresh 4.3.0 project; the database dump is restored before the new Brain
  starts. A schema downgrade is not automatic.
- `AEGIS_PROFILE=prod` still requires `MTLS_MODE=required`,
  `ENTERPRISE_STRICT=true` and a shared `RATE_LIMIT_STORAGE_URI`.
- The legacy `X-Client-Cert` header is rejected; use
  `X-Client-Cert-Hash`.
- Re-enrollment of an existing host requires a host-bound token.

### Agents

- The Go agent reports `agent_version=4.3.0` and supports the `sensor`,
  `endpoint` and `unified` profiles.
- Existing Guard and NodeTrace installations keep running against the 4.3
  Brain, but the 4.3 bundle no longer contains their artifacts. A host that
  must be reinstalled or upgraded moves to the unified agent; there is no
  artifact-level fallback in this bundle.
- This release does **not** require or test rollback to the previous Java or
  Python agent. Do not promise that rollback in a pilot.

### Link and command delivery

- Link keeps the durable spool, atomic check+push, visibility timeout and
  idempotent ack.
- Command delivery is **at-least-once**. A crash after execution and before
  the ack can replay the same command. The UI now says `queued — not executed`
  and requires an agent ack before treating the action as run.
- The 50k Link boundary is a tested single-host limit, not a cluster claim.

## Upgrade

```bash
git fetch --tags
git checkout v4.3.0
cp .env.example .env  # merge; do not overwrite existing secrets
docker compose build aegis-brain aegis-link aegis-frontend
docker compose up -d
docker compose ps
curl -fsS https://aegis.local/health/ready
```

For a clean install in an isolated project, use new Docker project names and
new volumes. Do not reuse a 4.2.1 data volume without a verified backup.

## Rollback

```bash
# Server-only rollback: restore the pre-upgrade database first, then start the
# previous server tag. Agent rollback is outside the 4.3.0 scope.
docker compose down
git checkout <previous-tag>
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

If the previous release cannot read the new schema, restore the database
backup. Never run an older Brain against a newer schema without that restore.

## Release verification

Verify the downloaded bundle before installing:

```bash
sha256sum -c SHA256SUMS.txt
python scripts/release-smoke.py release --require-agent --require-image-sboms
```

The bundle ships `env.example` rather than `.env.example`: GitHub rewrites
asset names that begin with a dot. The installers accept either name.

The 4.3.0 bundle ships only the unified agent: `unified-latest.zip` on Windows
and `unified-latest.tar.gz` on Linux, plus the versioned `unified-4.3.0.*` OTA
copies. The Windows archive contains `aegis-agent.exe` and `aegis-etw.exe`; the
Linux archive contains `aegis-agent`, `aegis-collector` and
`aegis_exec.bpf.o`. Guard/NodeTrace artifacts are not present.

The tag workflow signs `SHA256SUMS.txt` with cosign keyless OIDC, verifies the
signature, and attaches the bundle next to the release assets. The package
signature is separate: the MSI requires the operator's Authenticode
certificate and the deb requires the operator's GPG key. Until `v4.3.0` is
tagged, those signatures are an implemented path, not a published artifact.
The release also carries a build-provenance attestation. See
`docs/RELEASE_SIGNING.md`.
## Upgrading from 4.3 to 5.0 — the legacy agents are gone

5.0 removes the Java endpoint agent, the Python host agent and the Java
gateway. The unified Go agent is the only agent, and the Brain serves the
syslog receiver that the gateway used to provide.

### What must be changed before starting 5.0

- **Agent environment.** The agent no longer reads `NODETRACE_*`. Rename them:

  | 4.3 | 5.0 |
  |---|---|
  | `NODETRACE_CONFIG` | `AEGIS_CONFIG` |
  | `NODETRACE_VERSION` | `AEGIS_VERSION` |
  | `NODETRACE_DEVICE_NAME` | `AEGIS_DEVICE_NAME` |
  | `NODETRACE_SERVER_URL` | `AEGIS_SERVER_URL` |
  | `NODETRACE_REGISTER_URL` | `AEGIS_REGISTER_URL` |
  | `NODETRACE_UPDATE_URL` | `AEGIS_UPDATE_URL` |
  | `NODETRACE_HEARTBEAT_URL` | `AEGIS_HEARTBEAT_URL` |
  | `NODETRACE_TOKEN_FILE` | `AEGIS_TOKEN_FILE` |
  | `NODETRACE_IDENTITY_DIR` | `AEGIS_IDENTITY_DIR` |
  | `NODETRACE_AUDIT_LOG` | `AEGIS_AUDIT_LOG` |
  | `NODETRACE_EBPF`, `NODETRACE_EBPF_COLLECTOR`, `NODETRACE_EBPF_OBJ` | `AEGIS_EBPF`, `AEGIS_EBPF_COLLECTOR`, `AEGIS_EBPF_OBJ` |
  | `NODETRACE_AUDITD` | `AEGIS_AUDITD` |

  `secret.json` and `config.json` keep their shape, so an enrolled host keeps
  its identity.

- **Enrollment tokens.** `agent_type` is always `unified`. Tokens issued for the
  removed types must be reissued; `both` is still accepted and resolves to the
  unified agent.
- **Gateway.** Delete any firewall or rsyslog rule that pointed at port 1514 on
  the gateway host and send syslog to the Brain on `SYSLOG_PORT` (published as
  `127.0.0.1:5514` udp/tcp by the default compose file).
- **Compose.** The `aegis-link` service and the `link_spool` volume no longer
  exist. `docker compose up -d --remove-orphans` drops the old container.

### What the upgrade does by itself

- Alembic revision `0026` drops the per-product agent status columns from
  `discovered_hosts`; the Brain applies it on startup before serving traffic.
  A database that never had them (fresh install) is unaffected.
- Agent records keep the `agent_type` value they already store. The console
  treats every agent as one fleet; `unified` is what new enrollments write.

### Rollback

There is no rollback to the removed agents: their binaries are not built or
shipped by 5.0. The supported rollback boundary is the server stack (previous
image tag and a verified backup of the 4.3 database). Reinstalling a 4.3 agent
against a 5.0 Brain is not supported and not tested.
