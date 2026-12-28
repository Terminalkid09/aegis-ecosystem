# Aegis 5.0 — master plan (one cycle, staged waves)

Status: 2026-11-29 (revision 5). Supersedes `docs/PLAN_4.4.md`. Nothing here is
merged: `v4.3.0` (`0c92ce5`, 70 assets, tag run `45433766631`) remains the
published release and the last controlled-pilot claim.

> **Execution authority update (2026-12-28):** this master plan preserves the
> original scope and decision history. For the current Aegis-only execution
> order, parallel workstream protocol, local evidence baseline, package/CI/GA
> gates and zero-budget constraints, follow [`docs/AEGIS_5.0_ACTION_PLAN.md`](AEGIS_5.0_ACTION_PLAN.md).
> Historical references below to merging into `dev` (or any protected branch)
> are superseded: `main` is excluded; on 2026-12-28 Cristian authorized local
> integration of verified, traceable lanes into `dev` (no push, tag or deploy).
> Kraken has a separate execution plan at
> [`docs/KRAKEN_5.0_ACTION_PLAN.md`](KRAKEN_5.0_ACTION_PLAN.md); its scope and
> gates are not covered by the Aegis action plan.

Decisions are numbered as in the working record, which starts at **5** because 1–4
were the scope, wave and ordering decisions folded into the opening sections of
this document. A brief may cite decisions 5–9 by number; nothing cites 1–4 as a
page to read.

## Decision: one 5.0 cycle, four waves, scope settled on 2026-11-26 and revised on 2026-11-28

`PLAN_4.4.md` was written to remove 4.3's declared limits and nothing else. What
arrived after it — firewall and DNS policy, a full UI/UX overhaul, Kraken as a
configurable lab, removal of the legacy agents, deeper sensors (telemetry,
process, kernel, network scan), and detection tuning to cut false positives and
false negatives — is a new operator surface and a new API. That is a major
version, so: **one cycle, `5.0.0`, four waves, at most four workstreams in
flight.**

### Revision 2 — what changed and why

Revision 1 (2026-11-25) had 4.4's evidence foundation as Wave 0 and then three
waves of features, with the UI rebuilt on three screens and the sensors only
repaired. That was too narrow for the scope actually requested, and its
"4 weeks" estimate was a floor, not an estimate: no rework budget, and it
described a smaller release than the one intended.

The three changes in revision 2:

1. **Ordering: schema before UI.** New sensor fields, new event kinds and new
   severities change contract **C2**. The UI is built on top of those events, so
   building the UI first means building it twice. Therefore **Wave 1 owns every
   additive schema change and closes the schema at its end**; Wave 2 builds the
   UI on a frozen contract. This single rule is what makes the UI overhaul
   affordable.
2. **Legacy removal is a workstream, not a cleanup.** `aegis-guard/` (64 tracked
   files, 8,971 lines of Java) and `NodeTrace/` (30 tracked files, 3,807 lines of
   Python) are referenced by **321 lines across 67 files outside their own
   directories** (code and config; the Markdown prose
   on top of that is WS-D's). The worst: 25 lines in `.github/workflows/ci.yml`,
   23 in `scripts/pack-artifacts.py`, 19 in `scripts/pilot.py`, 22 in
   `aegis-agent/internal/config/config.go`, and `app/api/v1/nodetrace.py` is a
   registered router. This is surgery on CI, packaging, config and the public
   API, and it is Wave 1 because everything else gets cheaper once it is gone.
3. **Detection quality is its own workstream.** Reducing false positives and
   false negatives without a baseline and a labelled negative corpus is
   unfalsifiable. WS-DT records the baseline first, then tunes, and its claims
   are corpus-bound like every other detection number in this repository.

Cost of the decision, stated openly: the release is **11–13 weeks**, not 4
(superseded by revision 4: 15–18 weeks, after WS-R entered Wave 1). The
earlier number was wrong in two specific ways (no rework budget, narrower
scope); it is not being quietly replaced by "however long it takes". The kill
criteria at the end of this document bound it.

### Revision 4 — flow visibility, on-device enforcement, the router (2026-11-28)

Revision 3 (2026-11-28, decision 5 below) sized the release at 96–118 PD and left
packet capture explicitly out of scope. That was wrong for this product, for a reason that only shows up on a
router: eBPF and auditd observe **local processes**, and a packet that enters
`eth0` and leaves `eth1` produces no syscall on the router at all. An agent on a
router therefore reported CPU and uptime and no security signal, and a firewall
rule that has to match a source and a destination address needs a 5-tuple the
agent did not produce. Three consequences, decided on 2026-11-28:

1. **WS-R exists** (`WS-R-flow-visibility.md`, 24–30 PD): a real flow source per
   OS, a bounded packet-capture session, and the device-side policy applier. It
   is Wave 1, not Wave 2, because its event type must be inside the C2 freeze —
   a flow event added afterwards rebuilds the UI timeline twice.
2. **WS-K moves to Wave 2.** "At most four workstreams in flight" is a
   merge-review limit, not a preference, and Wave 1 gains a member. Kraken's
   backend is the only Wave 1 stream with no schema and no shared file, so it is
   the one that moves. Nothing is dropped; the lab lands in Wave 2.
3. **The release grows, and the number is stated rather than absorbed:**
   128–159 PD and 15–18 calendar weeks, not 11–13 (superseded by revision 5:
   138–171 PD and 16–19 weeks, after WS-H entered Wave 2). Kill criteria 6 and 7
   bound the new work instead of letting it run.

### Decision 5 — `aegis-link` is removed (2026-11-28)

`aegis-link` is a Spring Boot gateway: 20 files, 16 of them Java, 1,744 lines. It
has four jobs,
and after 5.0 three of them have no caller left.

| Job | Who called it | After 5.0 |
|---|---|---|
| `POST /api/v1/events` → `LPUSH aegis:events` | `aegis-guard`, deleted in the same wave | gone with its client |
| `POST /api/v1/commands`, claims the Brain's queue with a Lua move-to-processing | legacy agents only | the Go agent polls `/telemetry/commands` |
| bounded queue + durable spool + `429 Retry-After` | the two above | nothing |
| **UDP 1514 syslog receiver** | appliances | **moves into the Brain (WS-A A7)** |

**What is not touched: Redis.** It is not Link's cache, it is the Brain's:
multi-worker rate limiting (`/enroll` 10/min included), the JWT blacklist, the AI
rate limit, the alert-policy `setex` state and the `aegis:events` queue all stay
exactly where they are. Nothing moves back into process memory (A1 closes that
claim in Wave 1). PostgreSQL, its partitions and `aegis:commands:*` stay too.

**What the removal buys, stated without inflation:** one container with
`mem_limit: 1g`, `cpus: "1.0"`, `pids_limit: 300` (`docker-compose.yml:194-205`);
one Maven build in CI; one SBOM entry, one Trivy target, one Prometheus scrape,
one systemd unit in the server package, one network surface (`:8080` and
`:1514/udp`); and one tier nobody has to test, patch or document again. It does
**not** make ingestion faster: Link is not in the path of any agent that
survives 5.0, so no latency claim is made or implied.

**What it costs, stated the same way:** appliance syslog now depends on the Brain
listening on a UDP port. UDP has no retransmission, so a Brain that is down loses
whatever the appliance sends during the outage — A7 declares a bounded in-process
queue and a drop counter, and does not pretend otherwise.

A7 creates the listener; L3b deletes the service and the **31** references that
remain once this plan's own prose, the counter, `aegis-guard/` and the 4.3
history are set aside (44 paths name it today); the `Removed` changelog entry is
the gatekeeper's and names the port an operator must re-point.

### Decision 6 — Metadata always, packets only on request (2026-11-28)

The question asked was "full capture, if it is not too heavy". It is too heavy,
continuously, and not only on a router: continuous full capture on a 128–256 MB
device fills the flash in minutes, and on a server it is a retention and privacy
design that nobody in this cycle has written. So 5.0 splits it:

- **Continuous: metadata only.** 5-tuple, direction, byte and packet counts,
  state, optional DNS qname, optional owning process. Never payload, never a
  content hash, never a decrypted TLS record.
- **Packets: a bounded session.** An operator asks for one host for one duration
  and one size cap (≤300 s, ≤64 MB, ≤100 000 packets, first cap wins). The agent
  writes a pcap ring buffer, uploads it once, deletes it at expiry, and the
  brain audits actor, device and reason.

This replaces the flat "no packet capture" line in revision 3, which was safe
and useless: it could not answer "which address do I block" either. What 5.0
still does **not** do is DPI or decryption, and the evidence file says the
capture session is a convenience, not a chain of custody.

Cost: WS-R, 24–30 PD. The alternative — no capture at all — leaves G7 shipping a
router agent that cannot see transit traffic, and that is a demo, not a product.

### Decision 7 — The brain decides, the device enforces (2026-11-28)

The WS-N model stays the source of truth: approval step, TTL on every rule,
dry-run by default, rollback token, allowlist for the control plane, refusal of
shared infrastructure. What changes is where a rule lands. Until now N2 applied
`nftables` on the host running the Brain, which is not where a router's traffic
passes and is not a laptop either.

- Two new brain-side providers (**N7** Linux, **N8** Windows) deliver the rule
  to the device over the authenticated command channel. The wire is **C11**.
- The device applies it (**R7** Linux `nftables` in a fixed `inet aegis` table,
  **R8** Windows named `advfirewall` group), reports the applied ruleset hash
  back, and re-applies after a reboot.
- **Endpoints are devices too.** A Windows 11 or Linux laptop gets the same
  provider, which is what makes "a firewall rule on individual PCs" true instead
  of aspirational — and on an endpoint the rule can additionally match the
  owning process, which the router cannot see.
- WFP is the better Windows API and is **not** in 5.0: it needs a callout driver,
  which is a different release with a different threat model.

Cost: N7/N8 4–5 PD, R7/R8 6 PD. The failure mode this buys protection against is
the real one: a Brain that is off must not leave a device with a half-applied
ruleset — at boot with no brain, the operator's ruleset stays untouched and a
counter says `policy_pending`.

### Decision 8 — One binary, four OS families, an honest matrix (2026-11-28)

"Full cross-platform" is a promise that has to be spelled out or it is a slogan.
5.0 commits to **one binary per target, from one commit, with one install and
one uninstall path per platform**:

| Target | Flows | On-device enforcement | Status |
|---|---|---|---|
| linux amd64, arm64 | conntrack, `AF_PACKET` fallback | `nftables` | supported, tested |
| linux armv7, mipsle | `AF_PACKET` | `nftables` | built; executed only where a device exists |
| windows amd64 | ETW TcpIp 12 (existing) | `advfirewall` | supported, tested |
| darwin amd64, arm64 | none | none | **build-only**: notarization needs an Apple identity and a signed distribution path |

macOS as a supported endpoint is an open question (OQ5), not an omission: it is worth
about 10 PD plus an Apple Developer account. Assuming build-only until it is
decided keeps the matrix true.

Cost: G8 (build matrix, `-check` output, install/uninstall runtime) 2–3 PD, P7
(bundles, one-command install, uninstall that leaves nothing) 2–3 PD.

### Decision 9 — Bait files are a tripwire, not a blocker (2026-11-29)

The proposal: leave files containing fake passwords around the machine, so that
whoever opens one is malware and is blocked at once. The technique is sound
(canary tokens / decoy credentials) and cheaper to add than it looks, because
the parts already exist: the FIM watcher in `guard/fim`, the Windows-event
parser in the brain, and the device enforcement WS-N is already building. Four
corrections separate the workable version from one that produces false incidents
and hands the attacker a switch.

1. **Windows does not report a read by default, and the plan must say so.**
   `ReadDirectoryChangesW` and `fsnotify` report create, write, rename and
delete — never a read. A read is visible only through an audit SACL on the bait
file (Security 4663, which needs the Object Access policy) or through the ETW
`Kernel-File` provider. Both are options; what is not an option is a watcher
that looks healthy and sees nothing — the same rule as `sensor_mode` in
decision 5 and S3. The host therefore reports which mechanism is live,
`audit-4663 | etw-file | open-inotify | none`, and `none` is a visible fleet
state, not a calm empty stream.
2. **The block is a policy decision with a TTL, not a reflex.** One read is a
   strong signal, not proof: an AV scanner, a backup agent, a search indexer or
the user's own search opens the same file. So the default response is one
`high` alert plus a containment **proposal**; automatic isolation happens only
when the operator pre-authorised it, and then over WS-N's C11 wire, with a TTL,
a rollback token and a `ruleset_hash` — never a local `kill` on an unverified
process path. Reads by declared scanners (`MsMpEng.exe`, `SearchIndexer.exe`,
backup agents named in config) are annotated `scanner`, not alerted.
3. **Instant isolation is also the attacker's lever.** Anything able to open one
   file could otherwise take a host off the network at will, and a
wipe-on-quarantine payload can be triggered deliberately. Isolation is
network-only, preserves the host and its memory, and is bounded (one host per
hit, an alarm budget per hour), so a bait cannot become a fleet-wide off
switch.
4. **The bait must be worthless as a credential.** Each file is generated per
   host with a unique `canary_id` and a username that exists in no directory; a
logon attempt with it (Security 4625) is a second, independent hit, and that
attempt — not the file read — is what proves someone tried to use it. Real
credentials are never bait, and no bait names a real domain or a real account.

What ships: generation and distribution from the brain (Desktop, Documents,
Downloads, OneDrive, `/home/*`, `/srv/share`), the per-OS read watcher, the
`DECOY_ACCESS` event, the `honeytoken_files` registry (host, path, `canary_id`,
hash, state), the alert and the proposal, and the triage tile. **No filesystem
filter driver**: without the audit policy, coverage is whatever the OS gives,
and the evidence file says which OS gave what.

What it is not: a replacement for detecting credential theft. LSASS access, the
browser credential databases and `SAM` reads are WS-S/WS-DT's detections; a decoy
file only catches something that goes looking for bait.

Cost: **WS-H, 10–12 PD**, Wave 2 and only after WS-N's device provider exists
(N7/N8 + R7/R8), plus S7 in Wave 1 — one event kind and its fields inside the
freeze, 1 PD inside WS-S's range. The release grows to **138–171 PD** and
**16–19 calendar weeks**; kill criterion 8 bounds it.

## The ordering rule that makes the waves work

1. **C2 opens once and closes once.** Wave 1 may add optional fields, new event
   kinds and new sensor capabilities. At the end of Wave 1 the schema is frozen
   for 5.0 and any later change is a `Changed`/`Added` entry with every consumer
   updated in the same PR. No UI work starts before that freeze is recorded in
   `docs/PLAN_5.0/STATUS.md`. Decision 9's `DECOY_ACCESS` kind is reserved inside
   that same window (S7) even though WS-H implements it in Wave 2: an event kind
   invented after the freeze rebuilds the timeline twice.
2. **New files are free; existing files are by appointment.** A workstream may
   create any file inside its own area. Editing a file outside it needs the
   owning workstream finished, or the gatekeeper to make the edit.
3. **Contracts are frozen** in `docs/PLAN_5.0/CONTRACTS.md`. A contract change is
   its own announced PR; it never rides inside a feature PR.
4. **At most four workstreams in flight.** The limit is merge-review capacity,
   not tokens. Wave 1 has five members *across* the wave and never five at once:
   WS-L runs first and alone (it is short, and it edits files WS-A needs), then
   WS-S, WS-A, WS-R and WS-G run together. WS-K moved to Wave 2 for exactly this
   rule (revision 4). Wave 2 has five and obeys the same rule: WS-H starts only
   once WS-N's device provider has landed (decision 9), because its containment
   is N7/N8's, not a second implementation.
5. **Security audits the code that ships.** Both audits run in Wave 3, after the
   feature freeze — not while features are landing. This is a change from
   revision 1, and it is the point of a freeze: an audit of a moving target
   certifies a version nobody will run.

## Non-functional targets: the optimization budget

"Optimize everything" is not a target. These are, and each row has an owner, a
measurement and a file the number goes into. Every target is a budget against
the **Wave 0 baseline** on the same host — not against a marketing number. A
stream that cannot measure its row writes `not measured` and does not make the
claim.

| Dimension | 5.0 commitment | Measured by | Owner |
|---|---|---|---|
| Security | no secret in `argv`, in a URL or in a log line; every new network surface (syslog UDP, policy engine, device applier) is either bound to a declared address or outbound-only, has a rate limit wherever it accepts input, and a threat-model entry; **payload leaves a host only inside an audited capture session** | G3, A7, WS-N, WS-R, WS-SA | G, A, N, R, SA |
| Speed | ingest p95 at 200 rps no worse than baseline; a host snapshot under 1% CPU at its 10 s interval; one flow event per closed flow does not move ingest p95; no UI chunk above 250 kB gzipped | A1 before/after, R6, `scripts/pilot_soak.py`, `ws_check.sh u` | A, R, U |
| Reliability | Brain down 10 minutes → nothing lost inside the declared spool cap, replayed in order; hard kill → service back under 30 s; 7 days with no RSS growth; an applied policy re-applies after a reboot and reports the same hash | G2, G6, R7, the formal soak | G, A, R, Q |
| Portability | one binary per target from one commit: linux amd64/arm64 (flows + enforcement), linux armv7/mipsle (built), windows amd64 (ETW flows + advfirewall), darwin build-only; every OS-specific call behind a build tag, never in the shared path; one install and one uninstall per platform | the CI matrix, G7, G8, P7 | G, R, P |
| Large data and flows | retention enforced by the job; partition pruning proven by `EXPLAIN`; API page size capped; a syslog burst absorbed or counted; **2 000 new flows/s and 10 000 concurrent per host at ≤5% CPU, with sampling and drops counted**; no unbounded queue anywhere | A6, A7, R6, `docs/benchmarks/5.0/` | A, R, Q |

Two rules keep the table from being decoration:

1. **The baseline comes first.** W0 T8 records it in
   `docs/benchmarks/5.0/baseline.md`: same host, same corpus, ingest p95 and
   throughput at 200 rps, agent RSS and CPU, image sizes, database size and the
   top slow queries, UI bundle size. A before/after on different hardware is not
   a measurement.
2. **A regression is a bug, not a trade.** If A1 or G6 makes p95 worse than the
   baseline beyond run-to-run noise, the change does not merge; the exception is
   written in the PR, not discovered after the tag.

## Waves

| Wave | Content | Concurrency | Gate to leave the wave |
|---|---|---|---|
| 0 | Evidence foundation: gate, `/metrics` multiprocess, shared state, agent retry, signing preflight, F823, contracts frozen, **the measured baseline** | 1 (+ gatekeeper) | 20 green gate runs; `/metrics` exact at 2 and 4 workers; contracts merged |
| 1 | **Legacy removal first (serial)**, then **sensors + schema close**, Aegis backend, **flow visibility (WS-R)**, agent runtime | 1 → 4 | C2 additions merged and **frozen** — the flow event included; sensor parity and volume measured; flow volume measured on the server profile; legacy reference count 0; `dev` green |
| 2 | **Full UI**, detection quality, network visibility, **Kraken backend + lab** (moved here in revision 4), **decoy bait (WS-H, after WS-N)**, docs + diagrams | 4 | Every screen in the audit's ranked list rebuilt or explicitly deleted; FP/FN baseline recorded; firewall dry-run proven and one rule applied on a real device; one bait file read on a real Windows and a real Linux host produced a `DECOY_ACCESS` alert |
| 3 | Security Aegis, security Kraken, then packaging, cleanup, RC freeze, 7-day soak | 2 (+2 read-only) | Criticals closed or accepted with owner; tag run green first attempt; soak recorded |

Wave 0 is serial because it is the instrument every other wave measures with.
Waves 1 and 2 are where parallelism pays. Wave 3 is semi-serial: audits are
read-only and parallel, then fixes are serial, then the release is frozen and
nothing merges until the soak ends.

**Soak runs in two senses, and they must not be confused:**

- *Continuous regression soak*: from the end of Wave 0, on `dev`, pinned image.
  A merge restarts the clock. A signal, not evidence, and it is cheap.
- *Formal 7-day soak*: in Wave 3, on the release candidate, recorded in
  `docs/benchmarks/5.0/soak-7d.md`. This one is evidence. No merge during it.

## Workstream roster

| ID | Brief | Owns | Wave | Blocking risk |
|---|---|---|---|---|
| — | `W0-evidence-foundation.md` | `app/core/metrics.py`, `entrypoint.sh`, `scripts/api_smoke.py`, `scripts/signing_preflight.py` | 0 | Yes: nothing else is measurable without it |
| WS-S | `WS-S-sensors.md` | `aegis-agent/internal/{telemetry,kernel,networkscan,event}/`, `aegis-agent/internal/guard/{etw,fim,monitor,yara}/`, `aegis-ebpf/`, C2 additions | 1 | Yes: fleet-wide, and it defines the schema |
| WS-A | `WS-A-aegis-backend.md` | `aegis-brain/**` except the WS-DT carve-out; the syslog listener that replaces Link is theirs (A7) | 1 | Yes: carries the HA and ingestion claims |
| WS-K | `WS-K-kraken-backend.md` | `services/kraken/**` | 2 (moved from 1 in revision 4: the four-stream limit) | No |
| WS-R | `WS-R-flow-visibility.md` | `aegis-agent/internal/{flow,capture,policyapply}/**` (new), `docs/benchmarks/5.0/flow-capture.md` | 1 | Yes: it runs on routers and on every monitored host, and its event type is part of the freeze |
| WS-L | `WS-L-legacy-removal.md` | deletion of `aegis-guard/`, `NodeTrace/`, **`aegis-link/`**, their CI jobs, packaging refs, `app/api/v1/nodetrace.py` | 1 (first, serial) | Yes: 321 reference lines in 67 files plus 44 paths naming `aegis-link` (31 burn-down targets); a missed one blocks the tag |
| WS-U | `WS-U-frontend.md` | `frontend/**` | 2 | Yes: it is the product |
| WS-DT | `WS-DT-detection.md` | `aegis-brain/app/rules/**`, `app/services/{heuristic_engine,anomaly_engine,correlation,incident_grouping,suppressions,detection_context}.py` | 2 | Yes: it is the detection claim |
| WS-N | `WS-N-network-visibility.md` | `app/services/policy/**` (new), `app/api/v1/policy.py` (new), `infra/**` | 2 | Yes: it touches the operator's network |
| WS-H | `WS-H-honeytokens.md` | `aegis-agent/internal/guard/honeytoken/**` (new), `app/services/honeytoken/**`, `app/api/v1/honeytoken.py`, `app/models/honeytoken*.py` (all new) | 2, after WS-N | No: nothing else depends on it, and its containment is WS-N's wire |
| WS-D | `WS-D-docs.md` | `docs/**` except `docs/PLAN_5.0/**`, `README.md`, `docs/diagrams/**`, `CHANGELOG.md` only via gatekeeper | 0–3 continuous | No, but a wrong claim is a lie at scale |
| WS-G | `WS-G-aegis-agent.md` | `aegis-agent/**` minus the WS-S packages and minus `internal/{flow,capture,policyapply}/` (WS-R), plus `aegis-agent/internal/guard/{actions,commands,outbox,platform,spool}/` | 1 | Yes: fleet-wide breakage |
| WS-SA | `WS-SA-security-aegis.md` | appraisal only; fixes by appointment | 3 | Yes: a published vulnerability |
| WS-SK | `WS-SK-security-kraken.md` | appraisal only; fixes by appointment | 3 | Yes: a published vulnerability |
| WS-P | `WS-P-packaging.md` | `.github/workflows/**`, `packaging/**`, `deploy/**`, `scripts/build-*` | 3 | Yes: a broken workflow blocks the tag |
| WS-C | `WS-C-cleanup.md` | anything, Wave 3 only, no behaviour change | 3 | Low |
| WS-Q | `WS-Q-evidence.md` | `docs/benchmarks/5.0/**`, evidence scripts, the labelled corpus request | 0–3 continuous | Yes: the claims rest on it |
| WS-GK | gatekeeper (this section) | `CHANGELOG.md`, version literals, `docker-compose*.yml`, `ci.yml` after WS-L, route registration in `app/main.py` and `app/api/v1/router.py`, dependency files, merges to `dev` | all | Yes |

`dist/`, `release/` and `.tmp/` are build output, not code: they are WS-C's
inventory, and they are already outside the deliverable. They are not part of
the legacy removal and must not be confused with it.

## Schedule and effort

Person-days are honest ranges for one competent agent per stream, including its
own tests. They are not promises; they are what the tag is sized against.

| Stream | Effort (PD) | Notes |
|---|---|---|
| W0 | 4–5 | serial, one owner; T8 is the baseline every later number is built on |
| WS-S | 10–12 | 32 Go files (20 non-test) across 8 packages, plus the schema; the critical path of Wave 1, though no longer its largest stream — WS-R is. S7 reserves WS-H's event kind, and its 1 PD is inside this range |
| WS-L | 4–5 | small diff, wide blast radius; 321 reference lines in 67 files plus the Link removal |
| WS-A | 11–13 | depends on W0; A7 is the syslog listener that replaces Link |
| WS-G | 13–19 | fleet-wide risk; G6 store-and-forward, G7 router profile, G8 the cross-platform matrix |
| WS-R | 24–30 | new in revision 4: the flow source per OS, the bounded capture session, the device applier |
| WS-K | 8–10 | independent of the schema; moved to Wave 2, effort unchanged |
| WS-U | 12–15 | full UI, on the frozen schema |
| WS-DT | 8–10 | baseline first, then tuning |
| WS-N | 10–13 | three providers, the DNS sinkhole, and the two device providers (N7, N8) |
| WS-H | 10–12 | bait generation and registry, two read mechanisms per OS (`4663` audit, `Kernel-File` ETW, `inotify` open watch), the alert and the containment proposal |
| WS-D | 6–8 | continuous, includes diagrams |
| WS-SA / WS-SK | 4 + 4 | read-only, adversarial |
| WS-P | 7–8 | MSI + deb from one commit, the ipk architectures, and the install/uninstall matrix |
| WS-C | 3 | no behaviour change |
| WS-Q | continuous | the 7-day soak is calendar, not effort |

**Total: 138–171 PD.** The arithmetic is in this file, not implied: revision 3
was 96–118 with packet capture explicitly out of scope; revision 4 adds WS-R
(24–30), G8 (2–3), N7/N8 (4–5) and the install matrix (2–3), which is +32…+41;
revision 5 adds WS-H (10–12). The earlier number was not wrong for the earlier
scope; the scope changed and the number changed with it.

**Calendar: 16–19 weeks with four streams in flight; 24–27 if serialised.** The
tail is fixed and not negotiable: 7 days of soak plus the evidence file, during
which nothing merges.

### Kill criteria (bound the release)

Days are counted from the first commit of Wave 0, not from a branch cut.
Revision 4 rescaled them (25/55/45/60 → 34/74/61/81) because the calendar moved
from 11–13 to 15–18 weeks; the proportions are the ones revision 3 chose, not new
hopes.

1. If Wave 1 has not closed the schema by **day 34**, drop the lowest-value WS-S
   task from the freeze and close the schema anyway. The UI cannot wait for a
   perfect sensor; it can wait for a stable contract.
2. If Wave 2 has not rebuilt the ranked screens by **day 74**, the remainder is
   explicitly deferred to 5.1 with the list in the release notes. A partial UI
   that is documented beats a complete UI that slips the soak.
3. **The soak is never compressed.** If the date is at risk, the artefact is
   called `5.0.0-rc`, not `5.0.0`. A three-day soak documented as seven is the
   one thing this plan forbids outright.
4. Only WS-C may slip to 5.0.1. It has no user-visible value.
5. **G7 is lab scope with a hard floor.** If no OpenWrt device is available by
   day 74, the static builds and the docs ship with `not executed on hardware`
   in the evidence file. The task never becomes "the router works" by default.
6. **Capture never blocks the release.** If the flow table cannot stay inside
   the declared CPU budget on the real device by **day 61**, 5.0 ships
   metadata-only flows and the pcap session (R5) is deferred to 5.1 with the
   reason in the evidence file. A router that routes badly to produce telemetry
   is not a security product.
7. **No provider claims "applied" without surviving a reboot.** If R7/R8 cannot
   re-apply and report the same ruleset hash by **day 81**, the device provider
   ships dry-run only and the DoD item stays unticked. A rule that disappears on
   reboot and says it was applied is worse than no rule.
8. **The bait never gates the release.** If WS-H cannot show one decoy read
   detected end-to-end on a real host by **day 74**, it ships detection-only in
   5.1 and the evidence file names the mechanism that did not work (`4663` audit
   vs `Kernel-File` ETW). A watcher that reports nothing while claiming to watch
   is the one outcome this criterion forbids.

## Orchestration: what is real and what is not

The requested shape is one orchestrator shell that launches worker shells, each
on a chosen model, reporting into one chat. Verified on 2026-11-26, not assumed:

- `freebuff` (0.2.38) accepts only `login` / `doctor` as commands; it has no
  prompt argument and no non-interactive mode.
- `codebuff` accepts an initial prompt but exposes no headless flag, no JSON
  output and no `--model`: only `--lite` / `--max` / `--plan`. Model choice
  belongs to the client, not to the session that launches it.
- Therefore a worker cannot be driven from inside a session: a spawned TUI waits
  for keystrokes that a captured pipe cannot send, and there is no machine
  readable result to read back.

What replaces it, and is already sufficient:

- **The briefs are self-contained.** Paths, invariants, acceptance, verification
  command, report template. Any session, on any model, can be handed exactly one
  brief and nothing else.
- **Reporting is files, not chat.** Every worker appends one block to
  `docs/PLAN_5.0/STATUS.md`. The orchestrator reads that file and runs
  `scripts/ws_check.sh`, which re-executes what each worker claims.
- **The orchestrator's real job** is: freeze contracts, assign file
  appointments, merge into `dev`, keep the ledger honest, and refuse a "done"
  that `ws_check.sh` contradicts.

Division of labour as agreed: the operator opens one session per brief and picks
the model; this session reviews each report against its acceptance criteria,
re-runs the checks, and rewrites a brief when a contract has to move. Nobody
merges their own work.

### Model assignment: requirements, not brand names

I cannot measure model quality from here and will not pretend benchmark
knowledge I do not have. What each role demands is measurable:

| Role | Hard requirement | Why it dominates the choice |
|---|---|---|
| W0 | Reliable multi-step tool use **and** the patience to measure | It is the run that calibrates the roster |
| WS-S, WS-A, WS-K, WS-L, WS-G, WS-R | Reliable multi-step tool use, 40–60k of real code, long test loops | They iterate `go test` / `pytest` dozens of times per PR; WS-R adds a capture loop and a netfilter applier, the two places where a wrong line takes a host off the network |
| WS-U | Design judgement, accessibility discipline, taste in dense data views | The output is judged by analysts, not by a test |
| WS-DT | Statistical honesty and a suspicious mind | Its output is a number people will quote |
| WS-SA, WS-SK | The largest context in the cycle, plus adversarial reading | A truncated view produces confident, wrong findings |
| WS-N | Blast-radius reasoning, OS-level precision | Wrong firewall code locks the operator out |
| WS-P | Deterministic, conservative | A broken workflow blocks the tag; no partial credit |
| WS-C | Cheap, fast, mechanical | Volume without judgement |
| WS-D, WS-Q | Fidelity to evidence | They rewrite claims that must match measured numbers |
| WS-GK | Discipline, not creativity | It merges, freezes and refuses; it never builds |

The 375k-class context belongs to WS-SA/WS-SK first and WS-DT second; the
cheap model belongs on WS-C and the orchestrator, never on WS-P or W0. **Wave 0
is the calibration run**: bounded, observable, with a contract. Decide the roster
from it, in writing, so it does not drift per session.

#### The roster, assigned

Neither `codebuff` nor `freebuff` exposes `--model`: the choice is made per
session by whoever opens it. That is exactly why it is written down here instead
of being left to the client.

| Tier | Used for | Why this tier and not the next one down |
|---|---|---|
| Frontier / largest context | WS-SA, WS-SK, WS-DT, WS-N | The audits read the whole surface and a truncated view returns confident wrong findings; WS-N's output can lock an operator out of a server |
| Strong coding agent, long tool loops | **W0**, WS-S, WS-A, WS-G, WS-R, WS-K, WS-L | Tens of `go test` / `pytest` iterations per PR; W0 is the calibration itself |
| Design judgement | WS-U | Judged by analysts, not by a test |
| Mechanical / cheap | WS-C, WS-D, WS-Q, WS-GK | Volume without judgement |
| Conservative, deterministic | WS-P | No partial credit: a broken workflow costs a tag |

Wave 0 runs on the *strong coding* tier on purpose: it is the run that calibrates
the tier, so running it on the cheapest competent model calibrates the wrong
thing. The confirmed roster is written here, with its date, before Wave 1 opens.

## Definition of done for 5.0.0

- [ ] Wave 0: 20 consecutive green `Compose E2E Gate` runs; `/metrics` totals
      exact at 2 and 4 workers; `/enroll` still 10/min/IP under both topologies;
      agent retry honours 429 headers; signing preflight fails closed with the
      exact missing-variable list.
- [ ] Schema: C2 closed at the end of Wave 1 and recorded in `STATUS.md`; every
      later change listed in the changelog with its consumers updated.
- [ ] Sensors: inventory measured (not estimated) for every collector in
      `telemetry/`, `kernel/`, `networkscan/`, `guard/{etw,fim,monitor,yara}/`;
      Windows/Linux parity table with the gaps named; per-host volume budget
      enforced by a declared sampling rule; eBPF load failure is a visible
      warning plus a metric, never a calm empty stream.
- [ ] Legacy: `aegis-guard/` and `NodeTrace/` deleted; reference count printed by
      `scripts/ws_check.sh l` is 0; no CI job, packaging script, SBOM entry or
      API route depends on them; the `Removed` changelog entry names what an
      operator loses.
- [ ] Link: `aegis-link/` deleted; its compose service, Maven job, SBOM entry,
      systemd unit and Prometheus target gone; **Redis unchanged** (rate limiter,
      blacklist, AI limit, alert policy, `aegis:events`); the syslog listener
      writes `syslog_events`, proven by a test that reads the row back through
      `GET /api/v1/syslog` — that table has had no writer since it was created.
- [ ] Resilience: with the Brain stopped for ten minutes the agent keeps running
      and delivers the buffered telemetry after restart within the declared spool
      cap; on a router the same, with its smaller cap; loss beyond the cap is
      counted and documented, never silent.
- [ ] NFR: every row of the target table has a measurement file, or an explicit
      `not measured` with the missing input named.
- [ ] Bait: a decoy file read on a real Windows host and on a real Linux host
      each produce one `DECOY_ACCESS` alert carrying host, `canary_id` and the
      reading process; a read by a declared scanner is annotated `scanner`, not
      alerted; automatic isolation happens only under an operator policy, and
      its TTL and rollback are proven; a host whose OS gives no read mechanism
      reports `none` instead of silence.
- [ ] Detection: per-rule baseline recorded before any tuning, delta measured
      with the same method, and every claim carries the corpus checksum. Rules
      with zero hits are justified or deleted. Suppressions cannot hide a
      `critical` (asserted by test).
- [ ] UI: audit written; tokens defined once; **every screen in the ranked list
      rebuilt or explicitly deleted**; no chunk above 250 kB gzipped; keyboard
      path for triage; loading, empty, error and permission-denied states.
- [ ] Network visibility: dry-run, TTL, approval, audit and rollback per rule;
      three brain-side providers plus a DNS sinkhole; **N7/N8 deliver to the
      device and R7/R8 apply there**; a physical test stating what it did to a
      real host, including the rule that survived a reboot.
- [ ] Flow visibility: one `NETWORK_FLOW` event per closed flow, on Linux and on
      Windows, validating against the same frozen schema; the table stays under
      its cap at 2 000 new flows/s with `dropped` and `sampled` reported; payload
      exists only as a bounded, audited, expiring capture session.
- [ ] Enforcement on endpoints: a rule applied on a Windows PC and on a Linux
      laptop by the device, verified by an actual connection attempt, removed by
      policy id without touching the operator's own rules.
- [ ] Install: one command per platform from one commit; uninstall leaves no
      service, no rule group, no spool and no identity behind.
- [ ] Security: both audits published on the frozen tree, every Critical/High
      closed or accepted with an owner and a date.
- [ ] Docs: `DOCS_MAP.md` published; every command block run or marked not
      runnable; diagrams regenerated from their `.drawio` source and embedded as
      `.svg`; every number linked to its evidence file.
- [ ] Packaging: MSI and deb built and verified from the same commit; the
      release labelled honestly (pilot vs production signing).
- [ ] Evidence: 7-day soak, multi-host failover, restore drill, real labelled
      corpus — recorded, or declared not executed with the missing input named.
- [ ] Tag run green on the first attempt.

## What 5.0 will not claim

Same discipline as `docs/RELEASE_POLICY.md`. Not allowed in any 5.0 material:

- "exactly-once" — the command path is at-least-once and stays that way;
- "production detection rate" — corpus-bound, and the checksum must accompany it;
- **"false positives reduced by X%"** without a labelled negative corpus that
  contains false positives to begin with;
- "full sensor coverage" without naming the OS and kernel version it was
  measured on;
- "legacy agents removed" until CI, packaging, SBOM, API and docs all agree;
- "network containment certified" — rules are applied, logged and reversible;
- "deep packet inspection" or "TLS inspection" — headers and metadata only, plus
  an explicit packet-capture session;
- "malware is blocked by opening a decoy" — the file is a tripwire; containment
  is an operator policy with a TTL, and a scanner or a backup agent reads the
  same file;
- "decoy files replace credential-theft detection" — they catch what goes looking
  for bait, not LSASS access or a browser database read;
- "file reads are visible on every OS" — only where `4663` auditing, `Kernel-File`
  ETW or an `open` watch exists, and each host reports which one it uses;
- "forensic-grade capture" — the session is bounded, expiring and has no chain
  of custody;
- "the agent is a firewall" — it applies named rules and reports them; it does
  not replace the operator's edge firewall;
- "full cross-platform" without the matrix: which OS captures, which enforces,
  and which is build-only (macOS), stated per row;
- "production signing" without the operator's Authenticode and GPG identities;
- "HA proven" beyond the topologies actually drilled;
- "no event is ever lost" — at-least-once stops at the declared spool cap, and
  the cap is a number in the docs, not an adjective;
- "appliance syslog is reliable" — it is UDP, and the Brain's queue is bounded;
- "the router profile is supported in production" — 5.0 ships it as lab scope
  and the evidence names the device model and OpenWrt version it ran on;
- "faster than 4.3" without a before/after on the same host.

## Out of scope for 5.0

- Continuous packet capture, payload inspection and TLS decryption: 5.0 ships
  metadata flows and a bounded, expiring capture session (R5), and nothing else.
- A WFP callout driver, an Npcap dependency, and macOS as a supported endpoint
  (notarization needs an Apple identity; build-only stays until decided).
- NetFlow/IPFIX/sFlow ingestion: the agent sees what its host sees, and a
  central flow collector is a 5.1 conversation with its own storage design.
- New collectors beyond the inventory WS-S publishes in its first task.
- Kernel modules of our own; eBPF and OS-native telemetry only.
- Dropping the legacy database tables (history stays; only routes and code go).
- A filesystem filter/minifilter driver for read interception: reads are
  observed through OS auditing or ETW, and where the OS cannot provide them the
  evidence file says so.
- Translation of the remaining Italian code comments (decision of 2026-11-24).
- Kubernetes/Helm, Kafka/Redpanda, multi-tenancy: still gated by
  `docs/ROADMAP_LIVE_VALIDATION.md` Phase 4 thresholds.
- Windows pre-login server availability: separate decision.
- Restoring or maintaining the legacy agents in any form.

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| Sensor schema drifts after the freeze and the UI breaks | Freeze recorded in `STATUS.md`; `ws_check.sh u` builds against the frozen schema; a late change needs both streams in one PR |
| Legacy removal breaks CI or packaging | Reference count is the burn-down; WS-L removes CI jobs only after the gatekeeper confirms they are not required status checks |
| Two workstreams need the same brain file | Explicit carve-out in `CONTRACTS.md` C9; appointment by the gatekeeper |
| Detection tuning optimises a corpus that has no negatives | Baseline first; if the corpus lacks negatives, the claim is downgraded in writing, not in private |
| A worker reports work it did not verify | The gatekeeper re-runs `ws_check.sh`; STATUS entries carry command and real exit status |
| Soak or corpus evidence arrives late | WS-Q opens in Wave 0; 5.0 does not depend on a marketing date, and the report names what was not executed |
| Network visibility locks an operator out | Dry-run default, TTL on every rule, rollback printed before the apply |
| A capture loop costs more than the device can pay | R6 measures at twice the declared ceiling; kill criterion 6 ships metadata-only rather than a router that routes badly |
| A device keeps a rule the Brain no longer knows about | Applied state per device with the ruleset hash (N5, C11); the rollback token stays valid on timeout; `pending_rollback` is a visible state, not a log line |
| A decoy fires on a scanner or a backup agent and isolates a healthy host | Scanner allowlist with a `scanner` annotation; isolation only under a pre-authorised policy with a TTL; an alarm budget caps a bait used as a fleet-wide off switch |
| A bait file is discovered and used by the attacker to look like a false positive | `canary_id` is per host and registered brain-side, so the file cannot be recreated elsewhere without a hit; the second signal is the logon attempt, which a legitimate reader never makes |
| A model was assigned to the wrong role | Wave 0 calibrates; reassigning after it is cheap, after Wave 1 it is not |

## Open questions (OQ1–OQ5)

Numbered separately from the decisions above, so "decision 5" and "OQ5" cannot be
confused by a reader or a brief.

- **OQ1.** Publish `5.0.0-alpha.1` at the end of Wave 0 as a downloadable
  checkpoint, or keep everything on `dev` until Wave 3?
- **OQ2.** Confirm the model→role mapping in writing after the Wave 0
  calibration.
- **OQ3.** Network visibility scope: the plan now carries five providers
  (`nftables` on the Brain's host, `pfsense`, `aws_sg`, and the two device
  providers N7/N8) plus one DNS sinkhole. Confirm all five ship in 5.0, or narrow
  the first release to `nftables` + the two device providers + the sinkhole.
- **OQ4.** Legacy API removal: delete `/api/v1/nodetrace` outright in 5.0, or
  answer `410 Gone` for one cycle so an old client gets a clear error instead of
  a 404.
- **OQ5.** macOS: build-only in 5.0, or a supported endpoint with flow capture
  (`BPF`) and `pf` enforcement? The second needs an Apple Developer identity,
  notarization and about 10 PD. **Assumed build-only** until it is decided.

OQ3 and OQ4 change what a brief asks for, so both are answered before Wave 0
opens. OQ1 and OQ2 are answered by the end of Wave 0. Decisions 5–8 above are
**taken** on 2026-11-28 and are not on this list.
