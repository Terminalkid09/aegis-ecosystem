# WS-SK — Security appraisal, Kraken

Role: security reviewer with offensive background. Wave 3, read-only until the
feature freeze.
Kraken is the component that deliberately gets attacked, so its threat model is
the opposite of Aegis's: assume the adversary is already talking to it.

Owns: the report. Fixes by appointment only.

---

## Method

Same rubric and finding format as `WS-SA-security-aegis.md` (Critical, High,
Medium, Low, Info — every finding with file:line, exploitation path,
preconditions, fix, verification). Do not soften a finding because the component
is "a decoy": a compromised decoy is a foothold on the same host as the SOC.

## Targets

- **Escape from the decoy to the host.** Every protocol engine is an attack
  surface: `asyncssh`, `pyftpdlib`, `impacket`, `xrdp`, the sandbox-backed
  shells. Check for path traversal in the decoy filesystem, command injection in
  the fallback shell, deserialisation, and whether a shell reached inside the
  container can touch a mounted volume or the docker socket.
- **The sandbox boundary.** `Dockerfile.sandbox`, `sandbox-init.sh`,
  `broker/`: is the broker reachable from the decoy, what can a decoy process do
  to it, and can a decoy reach the internal network or the Brain?
- **Default exposure.** The base compose keeps listeners internal, the overlay
  publishes them. Verify that no default makes a decoy publicly reachable, and
  that a profile cannot accidentally publish a management port.
- **Captured credentials.** NetNTLMv2 hashes, SSH passwords, FTP uploads: what is
  stored, where, for how long, who can read it, and whether it can be exported by
  an unauthenticated request. Captured hashes are the most sensitive data this
  product holds.
- **Uploads.** File drops and uploads are attacker-controlled content: size
  limits, storage location, content-type trust, and whether an uploaded file is
  ever executed or rendered.
- **Its own auth and API.** The Kraken API is reachable from the dashboard: token
  handling, object-level authorization, and whether an event from a decoy can be
  used to influence the UI (stored XSS through a captured user-agent or path is
  the realistic path here).
- **Retention versus evidence.** Deleting samples is a privacy feature and an
  evidence hazard: check that deletion cannot be triggered by an unauthenticated
  caller and that an assertion never depends on data already deleted.
- **Supply chain.** Pinned versions of the protocol libraries, and whether a
  CVE in `impacket`/`asyncssh` has a documented response.

## Deliverable

`docs/SECURITY_REVIEW_KRAKEN_5.0.md`, same structure as the Aegis review, plus a
short section "safe to expose publicly: yes/no/with which profile" that an
operator can act on without reading the rest.

Findings exported to YouTrack through the existing path.

## Fixes in Wave 3

Same rules as WS-SA: cause plus regression test, no contract change inside a fix
PR, and any accepted risk carries owner, reason and date. A decoy that is
trivially escapable must not ship with an "accepted" note unless the deployment
guidance says so explicitly.

## Verify

`scripts/ws_check.sh sk`, plus the specific test per fix.

## Out of scope

Attacking systems you do not own, real malware handling, and redesigning the
honeypot architecture (that is WS-K's scope, informed by your findings).
