from fastapi import APIRouter
from app.api.v1 import auth, vault, osint, ai, telemetry, enroll, history, rules, discovery, ws, playbooks, syslog, audit, deploy, repoint, total, incidents, ocsf, ingest, search, integrations, fim, yara, users, telegram, deception, timeline, detections, suppressions, demo, flows, policy, honeytoken, sentinelx, time_machine, soc_workbench

api_router = APIRouter()

api_router.include_router(auth.router, prefix="/auth")
api_router.include_router(vault.router, prefix="/vault")
api_router.include_router(osint.router, prefix="/osint")
api_router.include_router(ai.router, prefix="/ai")
api_router.include_router(telemetry.router, prefix="/telemetry")
api_router.include_router(history.router, prefix="/telemetry")
api_router.include_router(enroll.router, prefix="/enroll")
api_router.include_router(rules.router, prefix="/rules")
api_router.include_router(discovery.router, prefix="/discovery")
api_router.include_router(deploy.router, prefix="/deploy")
# Signed two-person Brain re-point for Go agents.
api_router.include_router(repoint.router, prefix="/deploy")
api_router.include_router(total.router, prefix="/total")
api_router.include_router(incidents.router, prefix="/soc")
# L2: alert investigation, normalized entity pivots, saved queries and hunting.
api_router.include_router(soc_workbench.router, prefix="/soc")
api_router.include_router(playbooks.router, prefix="/soar")
api_router.include_router(syslog.router, prefix="/syslog")
api_router.include_router(ocsf.router, prefix="/ocsf")
# SIEM v4: ingestione multi-sorgente e ricerca sugli eventi normalizzati.
api_router.include_router(ingest.router, prefix="/ingest")
api_router.include_router(search.router, prefix="/search")
api_router.include_router(timeline.router, prefix="/timeline")
api_router.include_router(time_machine.router, prefix="/time-machine")
api_router.include_router(flows.router, prefix="/flows")
# WS-N: firewall/DNS policy (rules, approval, dry-run, apply, rollback, capture).
api_router.include_router(policy.router, prefix="/policy")
# Canonical split APIs: Firewall, DNS and Packet Capture. Legacy /policy stays as alias.
api_router.include_router(policy.firewall_router, prefix="/firewall")
api_router.include_router(policy.dns_router, prefix="/dns")
api_router.include_router(policy.capture_router, prefix="/capture")
# SentinelX: arricchimento automatico, verdetti, regole e proposte draft.
api_router.include_router(sentinelx.router, prefix="/sentinelx")
# WS-H: decoy files, inventory and containment proposals.
api_router.include_router(honeytoken.router, prefix="/honeytoken")
api_router.include_router(detections.router, prefix="/detections")
api_router.include_router(suppressions.router, prefix="/suppressions")
# Kraken remains a separate service: the Brain only exposes a read-only
# overview and the delegated-SSO assertion used by the Aegis console.
api_router.include_router(deception.router, prefix="/deception")
api_router.include_router(audit.router, prefix="/audit")
# Chiavi di integrazione (OSINT ecc.): stato mascherato + override da UI.
api_router.include_router(integrations.router, prefix="/integrations")
api_router.include_router(fim.router, prefix="/fim")
api_router.include_router(yara.router, prefix="/yara")
api_router.include_router(telegram.router, prefix="/telegram")
# Gestione account (admin): il flag `active` ora è enforcement, non decorazione.
api_router.include_router(users.router, prefix="/users")
api_router.include_router(ws.router, prefix="/ws")
# Tour della release: read-only, presente solo nelle immagini costruite da un tag.
api_router.include_router(demo.router, prefix="/demo")


@api_router.get("/health")
async def api_health():
    return {"status": "ok", "service": "aegis-brain"}
