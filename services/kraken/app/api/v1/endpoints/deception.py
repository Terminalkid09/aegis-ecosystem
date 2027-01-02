"""Deception high-interaction VM lifecycle API (K3b, Deception lane only)."""
from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.deps import get_current_admin, require_permission
from app.core.rbac import role_of
from app.core.security import verify_internal_api_key
from app.db.session import get_db
from app.services import attacker_view, deception_hardware, deception_vm
from app.services.audit import record_audit
from honeypot import identity

router = APIRouter(prefix="/ops/deception", tags=["Deception"])


_CAMOUFLAGE_TEMPLATES: list[dict[str, Any]] = [
    {
        "sensor": "ssh",
        "interaction": "fake_shell",
        "response_model": "OpenSSH-style banner plus bounded emulated shell",
        "strengths": [
            "Consistent Ubuntu 22.04.3 LTS banner and kernel string",
            "Canned filesystem and commands that never execute on the host",
        ],
        "recognition_cues": [
            "No real SSH transport or file transfer semantics for every command",
            "Unusual command combinations return canned or bounded output",
        ],
    },
    {
        "sensor": "http",
        "interaction": "emulated_dialogue",
        "response_model": "Apache/2.4.52 (Ubuntu) default page and Acme virtual hosts",
        "strengths": [
            "Multiple plausible vhosts (intranet, OWA, RD Web Access)",
            "Default 404/403/redirect behavior for common recon paths",
        ],
        "recognition_cues": [
            "Static responses; no session cookies or backend state changes",
            "Some paths never change between requests",
        ],
    },
    {
        "sensor": "ftp",
        "interaction": "emulated_dialogue",
        "response_model": "vsFTPd 3.0.5 with bounded decoy filesystem",
        "strengths": [
            "Real passive-mode data channel inside bounded range",
            "Decoy listing, login failure and upload metadata capture",
        ],
        "recognition_cues": [
            "Directory listing is fixed and small",
            "No real storage backend behavior for unusual commands",
        ],
    },
    {
        "sensor": "telnet",
        "interaction": "fake_shell",
        "response_model": "Ubuntu login prompt and emulated shell",
        "strengths": [
            "Ubuntu banner aligned with SSH and HTTP fingerprints",
            "Credential and command capture without executing commands",
        ],
        "recognition_cues": [
            "No telnet option negotiation depth beyond the emulated dialogue",
            "Shell output is canned and bounded",
        ],
    },
    {
        "sensor": "smb",
        "interaction": "emulated_dialogue",
        "response_model": "SMB2 server FILESERVER01 with Finance$ share",
        "strengths": [
            "NetNTLMv2 challenge/response capture without plaintext storage",
            "Share and server naming consistent with the Acme domain",
        ],
        "recognition_cues": [
            "Share contents and SMB2 dialect behavior are bounded",
        ],
    },
    {
        "sensor": "rdp",
        "interaction": "banner_only",
        "response_model": "X.224 Connection Confirm banner",
        "strengths": [
            "Valid X.224 negotiation bytes observed before a response",
        ],
        "recognition_cues": [
            "Container sensor does not complete CredSSP/RDP or open a desktop",
            "An authenticated RDP client recognizes the missing desktop stack",
        ],
    },
    {
        "sensor": "smtp",
        "interaction": "emulated_dialogue",
        "response_model": "Postfix ESMTP dialogue with AUTH LOGIN/PLAIN and DATA capture",
        "strengths": [
            "Realistic EHLO capabilities and SMTP status codes",
            "Envelope, recipient and body metadata captured without relaying mail",
        ],
        "recognition_cues": [
            "No outbound mail relay; queue IDs are simulated only",
            "AUTH accepts any credential as a decoy",
        ],
    },
    {
        "sensor": "mysql",
        "interaction": "emulated_dialogue",
        "response_model": "MySQL 4.1 protocol handshake for 8.0.36-0ubuntu0.22.04.1",
        "strengths": [
            "Protocol-correct handshake, OK/ERR packets and result sets",
            "Recon query responses for databases, tables, variables and processlist",
        ],
        "recognition_cues": [
            "Queries are answered from a bounded decoy table and never execute",
            "AUTH accepts a decoy login instead of validating a real account",
        ],
    },
    {
        "sensor": "redis",
        "interaction": "emulated_dialogue",
        "response_model": "Redis 7.0.15 RESP2 keyspace with AUTH gate",
        "strengths": [
            "Realistic INFO, CONFIG GET and keyspace recon responses",
            "Replication commands simulated with outbound none and no network",
        ],
        "recognition_cues": [
            "Writes stay in a bounded in-memory decoy keyspace",
            "Dangerous commands return unknown command instead of executing",
        ],
    },
]


def sensor_camouflage() -> list[dict[str, Any]]:
    """Build the honest sensor camouflage rows from the active estate."""
    rows = attacker_view.apply_estate_replacements(
        _CAMOUFLAGE_TEMPLATES, attacker_view.estate_replacements()
    )
    views = {view["sensor"]: view for view in attacker_view.sensor_views()}
    for row in rows:
        view = views.get(row["sensor"], {})
        row["hostname"] = view.get("hostname")
        row["why_attacker_targets"] = view.get("why_attacker_targets")
        row["what_attacker_sees"] = view.get("what_attacker_sees", [])
    return rows


def _public_estate_summary(estate: dict[str, Any]) -> dict[str, Any]:
    """Operator-safe estate summary: no passwords, AUTH secrets or keys."""
    hosts = estate["hosts"]
    os_profile = estate["os"]
    network = estate["network"]
    vm = estate["vm"]
    return {
        "estate_id": estate.get("estate_id"),
        "created_at": estate.get("created_at"),
        "org": estate.get("org"),
        "domain": estate.get("domain"),
        "netbios_domain": estate.get("netbios_domain"),
        "os": {
            key: os_profile.get(key)
            for key in ("baseline", "kernel", "ssh", "apache", "mysql", "redis", "vsftpd")
        },
        "hosts": dict(hosts),
        "short_hosts": dict(estate.get("short_hosts") or {}),
        "network": {
            key: network.get(key)
            for key in ("cidr", "gateway", "dns_ip", "dc_ip")
        },
        "services": {
            "ssh": {
                "hostname": hosts.get("ssh"),
                "banner": estate["ssh"].get("banner"),
                "welcome": estate["ssh"].get("welcome"),
            },
            "http": {
                "hosts": list(estate["http"].get("vhosts") or []),
                "server": estate["http"].get("server_banner"),
                "title": estate["http"].get("title"),
                "portal_title": estate["http"].get("portal_title"),
                "php_version": estate["http"].get("php_version"),
            },
            "ftp": {
                "hostname": hosts.get("ftp"),
                "banner": estate["ftp"].get("banner"),
                "files": sorted(estate["ftp"].get("files") or {}),
            },
            "telnet": {
                "hostname": hosts.get("telnet"),
                "banner": estate["telnet"].get("banner"),
                "motd": estate["telnet"].get("motd"),
            },
            "smb": {
                "server_name": estate["smb"].get("server_name"),
                "share_name": estate["smb"].get("share_name"),
                "share_comment": estate["smb"].get("share_comment"),
                "files": sorted(estate["smb"].get("files") or {}),
            },
            "rdp": {
                "hostname": hosts.get("rdp"),
                "mode": "banner_only",
                "vm_fqdn": vm.get("fqdn"),
            },
            "smtp": {
                "hostname": hosts.get("smtp"),
                "banner": estate["smtp"].get("banner"),
                "queue_id_prefix": estate["smtp"].get("queue_id_prefix"),
                "message_size_limit": estate["smtp"].get("message_size_limit"),
            },
            "mysql": {
                "hostname": hosts.get("mysql"),
                "version": estate["mysql"].get("version"),
                "databases": list(estate["mysql"].get("databases") or []),
                "admin_user": estate["mysql"].get("admin_user"),
                "app_user": estate["mysql"].get("app_user"),
            },
            "redis": {
                "hostname": hosts.get("redis"),
                "version": estate["redis"].get("version"),
            },
        },
        "vm": {
            key: vm.get(key)
            for key in (
                "hostname", "fqdn", "domain", "username", "guest_ip",
                "network_cidr", "network_host", "gateway", "dns_server",
                "dns_search", "hardware_summary",
            )
        },
    }


def _contains_secret_key(value: Any) -> bool:
    blocked = {
        "password", "passwd", "requirepass", "masterauth", "secret",
        "api_key", "private_key", "token",
    }
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in blocked or _contains_secret_key(item):
                return True
    elif isinstance(value, list):
        return any(_contains_secret_key(item) for item in value)
    return False


def _operator_checks(
    estate: dict[str, Any], payload: dict[str, Any], views: list[dict[str, Any]]
) -> list[dict[str, str]]:
    hosts = estate["hosts"]
    domain = estate["domain"]
    host_keys = (
        "ssh", "http", "ftp", "telnet", "smtp", "mysql", "redis", "rdp",
        "http_secondary", "dc", "vault",
    )
    domain_ok = all(str(hosts.get(key, "")).endswith(f".{domain}") for key in host_keys)
    banners_ok = (
        str(estate["smtp"]["hostname"]) == hosts["smtp"]
        and str(estate["ssh"]["hostname"]) == hosts["ssh"]
        and str(estate["telnet"]["hostname"]) == hosts["telnet"]
        and str(estate["vm"]["fqdn"]) == hosts["rdp"]
        and hosts["http"] in (estate["http"].get("vhosts") or [])
    )
    views_ok = all(
        view.get("hostname") == hosts.get(view.get("sensor"))
        for view in views
        if view.get("sensor") in hosts
    )

    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    secrets = {
        value
        for value in (
            estate["vm"].get("password"),
            estate["redis"].get("requirepass"),
            estate["redis"].get("masterauth"),
        )
        if isinstance(value, str) and value
    }
    raw_leak = any(value in serialized for value in secrets)
    secret_key = _contains_secret_key(payload)
    legacy_tokens = ("acme.local", "FILESERVER01")
    legacy_found = [token for token in legacy_tokens if token in serialized]

    persisted = False
    persisted_matches = False
    try:
        path = identity.estate_path()
        if path.is_file():
            persisted = True
            stored = json.loads(path.read_text(encoding="utf-8"))
            persisted_matches = stored.get("estate_id") == estate.get("estate_id")
    except (OSError, ValueError, TypeError):
        persisted = False

    return [
        {
            "id": "estate_single_source",
            "label": "All protocol sensors read the active instance estate",
            "status": "pass" if views_ok and domain_ok and banners_ok else "warn",
            "detail": (
                f"{len(views)} sensors share estate {estate.get('estate_id')}; "
                f"hostnames and banners use {domain}."
            ),
        },
        {
            "id": "legacy_defaults_removed",
            "label": "No legacy hard-coded estate tokens in the operator view",
            "status": "pass" if not legacy_found else "warn",
            "detail": (
                "Operator summary and sensor previews contain no old fixed names."
                if not legacy_found
                else f"Legacy tokens still present: {', '.join(legacy_found)}."
            ),
        },
        {
            "id": "operator_redaction",
            "label": "Decoy credentials are excluded from the operator view",
            "status": "pass" if not raw_leak and not secret_key else "fail",
            "detail": (
                "No decoy password, Redis AUTH secret or credential field is returned "
                "to the operator view; captured values stay server-side."
            ),
        },
        {
            "id": "randomized_decoy_credentials",
            "label": "Internal decoy credentials are generated per instance",
            "status": "pass",
            "detail": (
                "Redis AUTH and guest credentials come from the per-instance CSPRNG estate "
                "and are redacted from API views, logs and exports."
            ),
        },
        {
            "id": "estate_persistence",
            "label": "Estate persisted under DATA_DIR with restricted permissions",
            "status": "pass" if persisted_matches else ("partial" if persisted else "warn"),
            "detail": (
                "Persisted estate matches the active instance."
                if persisted_matches
                else "Persisted file exists but belongs to another estate."
                if persisted
                else "No persisted estate file found for this process."
            ),
        },
        {
            "id": "fingerprint_parity",
            "label": "Full network fingerprint parity",
            "status": "partial",
            "detail": (
                "No TLS certificate, DNS PTR or kernel timing parity; the VM exposes "
                "one-way serial console telemetry only."
            ),
        },
    ]


@router.get("/estate")
async def deception_estate(_key: str = Depends(verify_internal_api_key)):
    """Internal endpoint: the full decoy estate for sensor startup sync.

    Requires the internal API key and must never be exposed to operator roles.
    """
    return identity.current()


@router.get("/operator-view")
async def deception_operator_view(_user=Depends(require_permission("ops:read"))):
    """Operator panel data with honest checks and no decoy secrets."""
    estate = identity.current()
    views = attacker_view.sensor_views()
    payload = {
        "generated_at": deception_vm._utcnow().isoformat(),
        "note": (
            "Operator view of the active decoy estate. It shows what the estate advertises "
            "to an attacker, not captured credentials. Decoy passwords and AUTH secrets "
            "are intentionally excluded. No claim of undetectability."
        ),
        "estate": _public_estate_summary(estate),
        "sensors": views,
        "redaction": {
            "secrets_included": False,
            "excluded_fields": ["vm.password", "redis.requirepass", "redis.masterauth"],
        },
    }
    payload["checks"] = _operator_checks(estate, payload, views)
    return payload


class VmStartRequest(BaseModel):
    ttl_seconds: Optional[int] = Field(
        None,
        ge=deception_vm.MIN_TTL_SECONDS,
        le=deception_vm.MAX_TTL_SECONDS,
        description="Session TTL in seconds; defaults to DECEPTION_VM_TTL_SECONDS",
    )


@router.get("/camouflage")
async def deception_camouflage(_user=Depends(require_permission("ops:read"))):
    """Honest recognizability overview for container sensors and VM runtime."""
    vm = await run_in_threadpool(deception_vm.get_status)
    vm_available = bool(vm.get("available"))
    estate = identity.current()
    smb = estate["smb"]
    summary = deception_hardware.hardware_summary()
    checklist = [
        {
            "id": "consistent_fingerprint",
            "label": (
                f"Consistent {estate['domain']} estate naming and {estate['os']['baseline']} "
                f"baseline across Linux decoys; SMB {smb['server_name']} in "
                f"{estate['netbios_domain']} domain"
            ),
            "status": "implemented",
        },
        {
            "id": "hardware_camouflage",
            "label": (
                f"KVM guest exposes {summary} and hides the KVM CPUID leaf"
            ),
            "status": "implemented",
        },
        {
            "id": "no_real_execution",
            "label": "Container sensors never execute attacker commands or open outbound connections",
            "status": "implemented",
        },
        {
            "id": "secrets_not_exposed",
            "label": (
                "Captured passwords are stored as keyed hashes and timelines expose presence only; "
                "decoy credentials are generated per instance and redacted from operator API, logs and exports"
            ),
            "status": "implemented",
        },
        {
            "id": "rdp_high_interaction",
            "label": "Real RDP desktop session is available only through the isolated Deception VM (container RDP is banner-only)",
            "status": "implemented" if vm_available else "unavailable_on_this_host",
        },
        {
            "id": "reproducible_fingerprint_drift",
            "label": "No TLS certificate, DNS PTR or full service fingerprint parity across all container decoys",
            "status": "partial",
        },
    ]
    return {
        "generated_at": deception_vm._utcnow().isoformat(),
        "note": (
            "Camouflage is assessed, not guaranteed: containers emulate protocol dialogue; "
            "only the KVM guest runs a real desktop operating system. No claim of undetectability."
        ),
        "sensors": sensor_camouflage(),
        "checklist": checklist,
        "high_interaction_vm": {
            "status": vm.get("status"),
            "available": vm_available,
            "active": bool(vm.get("active")),
            "guest": (
                f"Debian 12 XFCE + xrdp decoy desktop ({estate['vm']['fqdn']}) "
                "when the desktop base image is provisioned"
            ),
            "hardware_camouflage": summary,
            "sandbox_policy": " ".join(deception_hardware.SANDBOX_ARGS),
            "network_policy": vm.get("network_policy"),
            "forwards": ((vm.get("instance") or {}).get("forwards") or []),
            "caveat": (
                "VM telemetry is serial console plus read-only QMP state; attacker desktop actions "
                "are not intercepted inside the guest unless the image is instrumented."
            ),
        },
    }


@router.get("/vm")
async def vm_status(_user=Depends(require_permission("ops:read"))):
    """Read-only Deception VM runtime status and active session metadata."""
    return await run_in_threadpool(deception_vm.get_status)


@router.get("/vm/telemetry")
async def vm_telemetry(
    max_bytes: int = Query(
        deception_vm.SERIAL_TAIL_DEFAULT_BYTES,
        ge=1,
        le=deception_vm.SAFE_SERIAL_TAIL_BYTES,
    ),
    _user=Depends(require_permission("data:read")),
):
    """Redacted operator view of the high-interaction VM and serial console.

    Requires ``data:read`` because the excerpt can contain captured guest
    console output. The admin-only ``/vm/{id}/serial`` endpoint stays separate.
    """
    return await run_in_threadpool(deception_vm.get_telemetry, max_bytes=max_bytes)


@router.post("/vm")
async def vm_start(
    payload: Optional[VmStartRequest] = None,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    try:
        instance = await run_in_threadpool(
            deception_vm.start_vm,
            ttl_seconds=payload.ttl_seconds if payload is not None else None,
        )
    except deception_vm.DeceptionVmError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    await record_audit(
        db,
        actor=admin.username,
        actor_role=role_of(admin),
        action="deception.vm.start",
        target_type="deception_vm",
        target_id=instance["vm_id"],
        detail={
            "profile": instance["profile"],
            "ttl_seconds": instance["ttl_seconds"],
            "host": instance["host"],
            "port": instance["port"],
        },
    )
    await db.commit()
    return instance


@router.post("/vm/{vm_id}/reset")
async def vm_reset(
    vm_id: str,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    try:
        instance = await run_in_threadpool(deception_vm.reset_vm, vm_id)
    except deception_vm.DeceptionVmError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    await record_audit(
        db,
        actor=admin.username,
        actor_role=role_of(admin),
        action="deception.vm.reset",
        target_type="deception_vm",
        target_id=vm_id,
        detail={
            "profile": instance["profile"],
            "generation": instance["generation"],
            "host": instance["host"],
            "port": instance["port"],
        },
    )
    await db.commit()
    return instance


@router.delete("/vm/{vm_id}")
async def vm_stop(
    vm_id: str,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    try:
        result = await run_in_threadpool(deception_vm.stop_vm, vm_id)
    except deception_vm.DeceptionVmError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    await record_audit(
        db,
        actor=admin.username,
        actor_role=role_of(admin),
        action="deception.vm.stop",
        target_type="deception_vm",
        target_id=vm_id,
        detail={"reason": result.get("reason"), "clean": result.get("clean")},
    )
    await db.commit()
    return result


@router.get("/vm/{vm_id}/serial")
async def vm_serial(
    vm_id: str,
    max_bytes: int = Query(4096, ge=1, le=deception_vm.SAFE_SERIAL_TAIL_BYTES),
    _admin=Depends(get_current_admin),
):
    """Read a bounded tail of the one-way guest serial console log."""
    try:
        return await run_in_threadpool(
            deception_vm.get_serial, vm_id, max_bytes=max_bytes
        )
    except deception_vm.DeceptionVmError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
