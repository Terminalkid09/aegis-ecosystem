"""WS-N N7/N8: provider ``aegis_agent`` — the Brain decides, the device applies.

Delivery uses the existing authenticated command queue (C5/C11): command names
``POLICY_APPLY`` and ``POLICY_ROLLBACK`` with the C11 ``policy`` object that
WS-R's ``internal/policyapply`` already parses. No inbound port, no SSH.
Device replies come back as command acks; the service parses them and compares
the reported ``ruleset_hash`` with the hash computed from the C11 request.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Any, Dict, List, Optional, Tuple

import redis.asyncio as redis

from app.core.redis_utils import get_redis_url
from app.services.command_queue import enqueue_command
from app.services.policy.constants import PolicyError
from app.services.policy.providers import ProviderResult, RuleView
from app.services.policy.validation import effective_match


def _match_payload(rule: RuleView) -> Dict[str, Any]:
    m = effective_match(rule)
    out: Dict[str, Any] = {}
    if m.get("src_cidr"):
        out["src_cidr"] = m["src_cidr"]
    if m.get("dst_cidr"):
        out["dst_cidr"] = m["dst_cidr"]
    if m.get("proto"):
        out["proto"] = m["proto"]
    if m.get("dst_ports"):
        out["dst_ports"] = m["dst_ports"]
    if m.get("src_ports"):
        out["src_ports"] = m["src_ports"]
    return out


def build_c11_request(rule: RuleView, *, op: str = "apply", dry_run: bool = False) -> Dict[str, Any]:
    nonce = rule.nonce if op == "apply" else f"{rule.nonce}-rollback"
    match_payload = _match_payload(rule) if op == "apply" else {}
    if op == "apply" and not match_payload.get("src_cidr") and not match_payload.get("dst_cidr"):
        raise PolicyError("C11 apply request has no src_cidr or dst_cidr; refusing an empty-match rule")
    req: Dict[str, Any] = {
        "op": op,
        "policy_id": rule.id,
        "action": rule.action,
        "match": match_payload,
        "ttl_s": rule.ttl_s,
        "dry_run": bool(dry_run),
        "nonce": nonce,
    }
    return req


def _linux_script(req: Dict[str, Any]) -> str:
    """Mirror of aegis-agent/internal/policyapply.BuildNFTScript (R7)."""
    m = req.get("match") or {}
    parts: List[str] = []
    if m.get("src_cidr"):
        parts.append("ip saddr " + str(m["src_cidr"]))
    if m.get("dst_cidr"):
        parts.append("ip daddr " + str(m["dst_cidr"]))
    proto = str(m.get("proto") or "tcp").lower()
    if proto in ("", "any"):
        proto = "tcp"
    if proto in ("tcp", "udp"):
        if m.get("src_ports"):
            parts.append(proto + " sport { " + ", ".join(str(p) for p in m["src_ports"]) + " }")
        if m.get("dst_ports"):
            parts.append(proto + " dport { " + ", ".join(str(p) for p in m["dst_ports"]) + " }")
    match_txt = " ".join(parts)
    action = req.get("action")
    if action == "block":
        verb = "drop"
    elif action == "allow":
        verb = "accept"
    else:
        raise PolicyError(f"action {action!r} needs a target this applier does not build")
    rule_line = (
        f'add rule inet aegis enforce {match_txt} counter {verb} '
        f'comment "{req.get("policy_id")}"'
    )
    return (
        "table inet aegis\n"
        "chain inet aegis enforce { type filter hook forward priority -100; policy accept; }\n"
        + rule_line + "\n"
    )


def _windows_args(req: Dict[str, Any]) -> List[str]:
    """Mirror of aegis-agent/internal/policyapply.BuildNetshAddArgs (R8)."""
    m = req.get("match") or {}
    action = req.get("action")
    if action == "block":
        verb = "block"
    elif action == "allow":
        verb = "allow"
    else:
        raise PolicyError(
            f"action {action!r} cannot be expressed in advfirewall "
            "(sinkhole needs a redirect advfirewall does not have)"
        )
    proto = str(m.get("proto") or "tcp").lower()
    if proto in ("", "any"):
        proto = "tcp"
    args = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        "name=Aegis-" + str(req.get("policy_id")),
        "dir=in", "action=" + verb, "profile=any", "protocol=" + proto,
    ]
    if m.get("src_cidr"):
        args.append("remoteip=" + str(m["src_cidr"]))
    if m.get("dst_cidr"):
        args.append("localip=" + str(m["dst_cidr"]))
    if m.get("dst_ports"):
        args.append("localport=" + ", ".join(str(p) for p in m["dst_ports"]))
    if m.get("src_ports"):
        args.append("remoteport=" + ", ".join(str(p) for p in m["src_ports"]))
    return args


def _match_has_ipv6(req: Dict[str, Any]) -> bool:
    match = req.get("match") or {}
    for key in ("src_cidr", "dst_cidr"):
        raw = match.get(key)
        if not raw:
            continue
        try:
            if ipaddress.ip_network(str(raw), strict=False).version == 6:
                return True
        except ValueError:
            continue
    return False


def expected_ruleset_hash(rule: RuleView, os_type: Optional[str]) -> Optional[str]:
    """Compute the hash the device must report for the C11 apply request."""
    try:
        req = build_c11_request(rule, op="apply", dry_run=False)
    except PolicyError:
        return None
    os_name = (os_type or "").lower()
    try:
        if "win" in os_name:
            canonical = " ".join(_windows_args(req))
        elif "linux" in os_name:
            if _match_has_ipv6(req):
                # The device applier builds IPv4-only nft rules ("ip saddr").
                # Do not claim a hash for a rule the device cannot apply.
                return None
            canonical = _linux_script(req)
        else:
            return None
    except PolicyError:
        return None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


class AegisAgentProvider:
    name = "aegis_agent"

    def dry_run(self, rule: RuleView, devices: Optional[List[Tuple[str, Optional[str]]]] = None) -> str:
        req = build_c11_request(rule, op="apply", dry_run=True)
        envelope = {"command": "POLICY_APPLY", "policy": req}
        text = "# C11 command POLICY_APPLY\n" + json.dumps(envelope, separators=(",", ":"), sort_keys=True)
        for device_id, os_type in (devices or []):
            os_name = (os_type or "").lower()
            if "win" in os_name:
                args = _windows_args(req)
                text += f"\n# device {device_id} ({os_type}): " + " ".join(args)
            elif os_name:
                script = _linux_script(req)
                text += (
                    f"\n# device {device_id} ({os_type}): nft -c -f - && nft -f -\n"
                    + script.rstrip()
                )
        return text

    async def _enqueue(self, device_id: str, command: Dict[str, Any]) -> Tuple[bool, str]:
        client = redis.from_url(get_redis_url(), decode_responses=True)
        try:
            result = await enqueue_command(client, device_id, command)
        except Exception as exc:  # Redis down: never count as applied
            return False, f"command queue unavailable: {exc}"
        finally:
            try:
                await client.aclose()
            except Exception:
                pass
        if not result.get("queued"):
            return False, f"command queue full ({result.get('depth')}/{result.get('limit')})"
        return True, "queued"

    async def apply(self, rule: RuleView, devices: List[Tuple[str, Optional[str]]]) -> ProviderResult:
        req = build_c11_request(rule, op="apply", dry_run=False)
        command = {"command": "POLICY_APPLY", "policy": req}
        rows: List[Dict[str, Any]] = []
        for device_id, os_type in devices:
            os_name = (os_type or "").lower()
            if os_name.startswith("win") and rule.scope == "egress":
                rows.append({
                    "device_id": device_id, "status": "failed",
                    "detail": "Windows advfirewall provider applies inbound rules only; use scope ingress",
                    "command": "POLICY_APPLY", "nonce": req["nonce"],
                })
                continue
            if os_name.startswith("linux") and _match_has_ipv6(req):
                rows.append({
                    "device_id": device_id, "status": "failed",
                    "detail": "Linux policyapplier supports IPv4 only; IPv6 CIDR is unsupported",
                    "command": "POLICY_APPLY", "nonce": req["nonce"],
                })
                continue
            ok, detail = await self._enqueue(device_id, command)
            rows.append({
                "device_id": device_id,
                "status": "pending" if ok else "failed",
                "detail": detail,
                "command": "POLICY_APPLY", "nonce": req["nonce"],
            })
        pending = [r for r in rows if r["status"] == "pending"]
        if not rows:
            return ProviderResult("failed", "no target device matched", devices=rows)
        if not pending:
            return ProviderResult("failed", "delivery failed for every target device", devices=rows)
        return ProviderResult("pending", f"queued to {len(pending)} device(s)", devices=rows)

    async def rollback(self, rule: RuleView, devices: List[Tuple[str, Optional[str]]]) -> ProviderResult:
        req = build_c11_request(rule, op="rollback", dry_run=False)
        command = {"command": "POLICY_ROLLBACK", "policy": req}
        rows: List[Dict[str, Any]] = []
        for device_id, os_type in devices:
            ok, detail = await self._enqueue(device_id, command)
            rows.append({
                "device_id": device_id,
                "status": "pending_rollback" if ok else "failed",
                "detail": detail,
                "command": "POLICY_ROLLBACK", "nonce": req["nonce"],
            })
        pending = [r for r in rows if r["status"] == "pending_rollback"]
        if not pending:
            return ProviderResult("failed", "rollback delivery failed for every target device", devices=rows)
        return ProviderResult("pending_rollback", f"rollback queued to {len(pending)} device(s)", devices=rows)
