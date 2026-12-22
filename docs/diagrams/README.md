# Diagrams

All public diagrams in this directory are **English-only**. The editable source
is `*.drawio`; the exported `*.svg` and `*.png` files are generated from it.
The `.drawio` source is the only place a diagram is edited. Never patch an
export by hand.

## Visual system

The diagrams share one presentation, not the draw.io defaults:

- graphite canvas with a restrained, semantic palette (blue = Aegis, violet =
  Brain, emerald = persisted data, rose = Kraken, amber = external/optional);
- a document header with **DOC ID, version, date and owner**;
- a source footer and a one-line legend on every page;
- one canvas size (1600 × 1000) so the eight pages read as a series;
- no vendor logos, screenshots, credentials or decorative clip art.

The version string and document IDs live in `scripts/generate_diagrams.py`.
Change them there, then re-export; do not edit a PNG or SVG by hand.

## Gallery

SVG is embedded because it is searchable, diffable and scales at page width.
The PNG is kept only as a 2× raster fallback for third-party renderers that do
not accept SVG; it is not embedded in current documentation.

### 1. Aegis + Kraken — end-to-end flow

![Aegis + Kraken end-to-end flow](./01-aegis-kraken.svg)

**Question:** which components exist in the two deployable services and which
single channel connects Kraken to Aegis? **Deliberately not shown:** internal
Brain modules, API routes, ports, authentication handshakes, deployment
topology, the legacy Link path removed in 5.0, and the flow-capture/device-applier
and policy modules.

[Editable source](./01-aegis-kraken.drawio) · [SVG](./01-aegis-kraken.svg) ·
[PNG fallback](./01-aegis-kraken.png)

### 2. Kraken standalone — file analysis and deception

![Kraken standalone file-analysis pipeline](./02-kraken-standalone.svg)

**Question:** how does a sample move from upload to a static or detonated
report without Aegis? **Deliberately not shown:** sensor protocols, campaign
scheduling, the multi-host lab (design only), storage backend choices and
retention timers.

[Editable source](./02-kraken-standalone.drawio) · [SVG](./02-kraken-standalone.svg) ·
[PNG fallback](./02-kraken-standalone.png)

### 3. Kraken → Aegis — signed event sequence

![Kraken to Aegis event sequence](./03-kraken-to-aegis.svg)

**Question:** how does a Kraken attack event reach an Aegis alert/incident
without losing events when the Brain is down? **Deliberately not shown:** exact
HMAC canonicalisation, retry backoff schedule, database schema and fallback
alert rule details.

[Editable source](./03-kraken-to-aegis.drawio) · [SVG](./03-kraken-to-aegis.svg) ·
[PNG fallback](./03-kraken-to-aegis.png)

### 4. At-least-once command queue

![At-least-once command queue](./04-command-queue.svg)

**Question:** what happens to a command between enqueue and ack, including a
crash before ack? **Deliberately not shown:** Redis key naming beyond the queue
prefix, Lua script internals, DLQ inspection commands and per-command
idempotency rules.

[Editable source](./04-command-queue.drawio) · [SVG](./04-command-queue.svg) ·
[PNG fallback](./04-command-queue.png)

### 5. Deployment, monitoring and external connections

![Deployment, monitoring and external connections](./05-deployment-monitoring.svg)

**Question:** where do Go agents, Aegis, Kraken, the shared monitoring stack,
the operator/VPN network, optional company monitoring, the Kubernetes chart and
the optional CAPEv2 host connect? **Deliberately not shown:** individual
firewall rules, TLS certificate/reverse-proxy configuration, exact Docker
bridge addresses, the Kubernetes pod network and alert receiver credentials.

[Editable source](./05-deployment-monitoring.drawio) · [SVG](./05-deployment-monitoring.svg) ·
[PNG fallback](./05-deployment-monitoring.png)

### 6. Firewall and DNS policy — approval, delivery and rollback

![Firewall and DNS policy](./06-firewall-dns-policy.svg)

**Question:** how does a firewall or DNS rule move from proposal to approval,
delivery, device acknowledgement and TTL rollback? **Deliberately not shown:**
provider HTTP payloads, every state transition, provider credentials, the full
nftables ruleset and the Kubernetes pod network.

[Editable source](./06-firewall-dns-policy.drawio) · [SVG](./06-firewall-dns-policy.svg) ·
[PNG fallback](./06-firewall-dns-policy.png)

### 7. AI Chat — read-only context, providers and citations

![AI Chat context and citations](./07-ai-chat-context.svg)

**Question:** what data can the AI assistant read, where does it go, when is
cloud opt-in required and how are citations stored? **Deliberately not shown:**
exact SQL queries, HTTP payload bodies, provider API keys, full prompt text
storage and every redaction regex detail.

[Editable source](./07-ai-chat-context.drawio) · [SVG](./07-ai-chat-context.svg) ·
[PNG fallback](./07-ai-chat-context.png)

### 8. Go agent re-point — signed, two-person Brain move

![Signed Go agent re-point](./08-agent-repoint.svg)

**Question:** how does an enrolled Go agent move to a new Brain without a silent
redirect or a credential in the signed payload? **Deliberately not shown:**
the full canonical test body, host ACL/ACL tools for MDM delivery, local
rollback file internals and per-agent fleet automation scripts.

[Editable source](./08-agent-repoint.drawio) · [SVG](./08-agent-repoint.svg) ·
[PNG fallback](./08-agent-repoint.png)

## Inventory

| Diagram | Source | Question | Embedded in | Last re-export |
|---|---|---|---|---|
| 01 Aegis + Kraken | `01-aegis-kraken.drawio` | Components and the single Kraken → Aegis channel | `docs/ARCHITECTURE.md`, this gallery | 2026-12-22 |
| 02 Kraken standalone | `02-kraken-standalone.drawio` | Upload → static/detonated report without Aegis | `docs/ARCHITECTURE.md`, this gallery | 2026-12-22 |
| 03 Kraken → Aegis | `03-kraken-to-aegis.drawio` | Signed event delivery with Brain down | `docs/ARCHITECTURE.md`, this gallery | 2026-12-22 |
| 04 Command queue | `04-command-queue.drawio` | Enqueue → ack, crash before ack | `docs/ARCHITECTURE.md`, this gallery | 2026-12-22 |
| 05 Deployment monitoring | `05-deployment-monitoring.drawio` | Agent/monitoring/VPN/Kubernetes/CAPEv2 connections | `docs/ARCHITECTURE.md`, `docs/MONITORING.md`, this gallery | 2026-12-22 |
| 06 Firewall and DNS policy | `06-firewall-dns-policy.drawio` | Approval, delivery, device ack, direct providers and TTL rollback | `docs/ARCHITECTURE.md`, `docs/benchmarks/5.0/network-policy.md`, this gallery | 2026-12-22 |
| 07 AI Chat context | `07-ai-chat-context.drawio` | Read-only snapshot, provider route, partial cloud redaction, citations | `docs/AI.md`, this gallery | 2026-12-22 |
| 08 Agent re-point | `08-agent-repoint.drawio` | Two-person signed move, verification, restart, host-bound re-enrollment | `docs/AGENT_REPOINT.md`, this gallery | 2026-12-22 |

No diagram contains a measured number; the only numbers are document IDs and
the date/version header. Any future number must come from a file in
`docs/benchmarks/5.0/` or be removed.

## Export

Generate both the XML and the exports with the repository script:

```bash
python scripts/generate_diagrams.py --render
```

The script finds the draw.io desktop CLI in the common Windows, macOS and Linux
paths. For a manual export on Windows:

```bash
"/c/Program Files/draw.io/draw.io.exe" -x -f png -s 2 \
  -o docs/diagrams/01-aegis-kraken.png \
  docs/diagrams/01-aegis-kraken.drawio
```

Use `-f svg` for the SVG export. The PNG is exported at 2× (3202 × 2002) and
the SVG remains vector, so both are readable when GitHub scales the gallery.

## Conventions

- **Solid line:** control/data path that exists today.
- **Dashed line:** optional, external, retry, or failure/recovery path.
- **Blue:** Aegis endpoint/control plane.
- **Violet:** Brain and Aegis UI/API.
- **Emerald:** persisted state (Postgres, Redis, object store).
- **Rose:** Kraken control plane and sensors.
- **Amber:** external or optional component.
- **Slate:** neutral actor, boundary or note.
- A new component must be added to `scripts/generate_diagrams.py` and to this
  table; do not hand-edit only the PNG.

## Re-export obligations

WS-L (agent topology), WS-S (sensor flow), WS-R (flow capture and device
applier), WS-N (policy path) and WS-K (lab) changed the system in 5.0. Diagram
05 adds the deployment/monitoring gap (agents → Brain, Prometheus scrapes
Brain/Kraken, VPN/TLS UI access, optional company monitoring, Kubernetes chart
scope and external CAPEv2). Diagram 06 adds the firewall/DNS policy path:
approval, command delivery to the device applier, direct providers and TTL
rollback. Diagram 07 adds the AI Chat bounded read-only context, provider
choice, partial cloud-redaction limit and citation persistence. Diagram 08
adds the signed two-person Go agent re-point and host-bound re-enrollment.
All sources and exports were regenerated on 2026-12-22 from
`scripts/generate_diagrams.py`; the generator no longer emits the legacy Link
edge or note (the removed 4.3 gateway). Flow capture internals and the
multi-host Kraken lab (design-only) remain deliberately not drawn and are
listed under "deliberately not shown" above. Future changes to a diagram
subject must edit the generator and run `python scripts/generate_diagrams.py
--render` again.
