"""WS-N providers: nftables host (N2), pfsense / aws_sg (N3), dnsmasq (N4).

Every provider returns a literal dry-run first. Apply and rollback use argv
lists or HTTP calls, never a shell string. Secrets never enter argv, URLs or
logs. A failing provider returns state ``failed`` and leaves the rollback
token valid (the service stores one before any external call).
"""
from __future__ import annotations

import asyncio
import datetime as _dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import tempfile
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.core.config import settings
from app.services.policy.constants import ERR_AWS_ALLOW_ONLY, PolicyError
from app.services.policy.validation import effective_match


@dataclass
class ProviderResult:
    state: str  # applied | failed | pending | rolled_back
    detail: str = ""
    ruleset_hash: str = ""
    rollback_token: Optional[str] = None
    devices: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class RuleView:
    """Attribute bag used by providers (works for ORM rows and test dicts)."""
    id: str
    action: str
    selector: str
    value: str
    match: Dict[str, Any]
    ttl_s: int
    scope: str
    provider: str
    nonce: str
    target_type: Optional[str] = None
    target: Optional[str] = None
    rollback_token: Optional[str] = None

    @classmethod
    def from_any(cls, rule: Any) -> "RuleView":
        g = (lambda k, d=None: rule.get(k, d)) if isinstance(rule, dict) else (lambda k, d=None: getattr(rule, k, d))
        return cls(
            id=str(g("id")), action=str(g("action")), selector=str(g("selector")),
            value=str(g("value")), match=dict(g("match") or {}), ttl_s=int(g("ttl_s") or 0),
            scope=str(g("scope") or "ingress"), provider=str(g("provider")),
            nonce=str(g("nonce") or ""), target_type=g("target_type"), target=g("target"),
            rollback_token=g("rollback_token"),
        )


def _redact(text: str, *secrets: str) -> str:
    out = str(text or "")
    for s in secrets:
        if s:
            out = out.replace(s, "***")
    return out[:2000]


# ── N2: nftables on the Brain host ──────────────────────────────────────────

def nft_script_for(rule: RuleView) -> str:
    m = effective_match(rule)
    if rule.action not in ("block", "allow"):
        raise PolicyError("nftables provider accepts only action block or allow")
    verb = "drop" if rule.action == "block" else "accept"
    src, dst = m.get("src_cidr"), m.get("dst_cidr")
    fam = "ip"
    if src and ipaddress.ip_network(src, strict=False).version == 6:
        fam = "ip6"
    if dst and ipaddress.ip_network(dst, strict=False).version == 6:
        if fam == "ip" and src:
            raise PolicyError("nftables match cannot mix IPv4 and IPv6 fields in one rule")
        fam = "ip6"
    parts: List[str] = []
    if src:
        parts.append(f"{fam} saddr {src}")
    if dst:
        parts.append(f"{fam} daddr {dst}")
    proto = str(m.get("proto") or "tcp").lower()
    if proto in ("tcp", "udp"):
        if m.get("src_ports"):
            parts.append(f"{proto} sport {{ {', '.join(map(str, m['src_ports']))} }}")
        if m.get("dst_ports"):
            parts.append(f"{proto} dport {{ {', '.join(map(str, m['dst_ports']))} }}")
    if not parts:
        raise PolicyError("nftables rule has no match fields; refusing an empty-match rule")
    match_txt = " ".join(parts)
    rule_line = f'add rule inet aegis enforce {match_txt} counter {verb} comment "{rule.id}"'
    script = (
        "table inet aegis\n"
        "chain inet aegis enforce { type filter hook forward priority -100; policy accept; }\n"
        + rule_line + "\n"
    )
    return script


def ruleset_hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def find_rule_handles(ruleset_output: str, policy_id: str) -> List[int]:
    handles: List[int] = []
    needle = f'comment "{policy_id}"'
    for line in ruleset_output.splitlines():
        if needle in line:
            m = re.search(r"handle (\d+)", line)
            if m:
                handles.append(int(m.group(1)))
    return handles


class NftablesProvider:
    name = "nftables"

    def _bin(self) -> str:
        return getattr(settings, "POLICY_NFT_BIN", "nft") or "nft"

    async def _run(self, argv: List[str]) -> Tuple[int, str]:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return 124, "command timed out"
        return proc.returncode or 0, (out or b"").decode("utf-8", "replace").strip()

    def _script_path(self, rule: RuleView) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", rule.id)
        return Path(tempfile.gettempdir()) / f"aegis-{safe}.nft"

    def dry_run(self, rule: RuleView) -> str:
        script = nft_script_for(rule)
        path = self._script_path(rule)
        return (
            f"{self._bin()} -c -f {path}\n"
            f"{self._bin()} -f {path}\n"
            f"# {path}:\n{script.rstrip()}"
        )

    async def apply(self, rule: RuleView) -> ProviderResult:
        try:
            script = nft_script_for(rule)
        except PolicyError as exc:
            return ProviderResult("failed", str(exc))
        if not shutil.which(self._bin()):
            return ProviderResult("failed", f"nft binary not found: {self._bin()}")
        path = self._script_path(rule)
        try:
            path.write_text(script, encoding="utf-8")
        except OSError as exc:
            return ProviderResult("failed", f"cannot write nft script: {exc}")
        try:
            rc, out = await self._run([self._bin(), "-c", "-f", str(path)])
            if rc != 0:
                return ProviderResult("failed", f"nft -c failed: {out}")
            rc, out = await self._run([self._bin(), "-f", str(path)])
            if rc != 0:
                return ProviderResult("failed", f"nft -f failed: {out}")
        finally:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        return ProviderResult("applied", "nftables rule applied", ruleset_hash=ruleset_hash_text(script))

    async def rollback(self, rule: RuleView, token: Optional[str] = None) -> ProviderResult:
        if not shutil.which(self._bin()):
            return ProviderResult("failed", f"nft binary not found: {self._bin()}")
        rc, out = await self._run([self._bin(), "-a", "list", "table", "inet", "aegis"])
        if rc != 0:
            low = out.lower()
            if "no such file" in low or "does not exist" in low:
                return ProviderResult("rolled_back", "table inet aegis not present")
            return ProviderResult("failed", f"nft list failed: {out}")
        handles = find_rule_handles(out, rule.id)
        if not handles:
            return ProviderResult("rolled_back", "rule not present (already rolled back or never applied)")
        deleted = []
        for handle in handles:
            rc, out = await self._run([
                self._bin(), "delete", "rule", "inet", "aegis", "enforce", "handle", str(handle),
            ])
            if rc != 0:
                return ProviderResult("failed", f"nft delete failed: {out}")
            deleted.append(handle)
        return ProviderResult("rolled_back", f"deleted handles {deleted}")


# ── N4: dnsmasq DNS sinkhole ───────────────────────────────────────────────

class DnsSinkholeProvider:
    name = "dns_sinkhole"

    def _dir(self) -> Path:
        return Path(getattr(settings, "POLICY_DNSMASQ_DIR", "/app/dnsmasq-policy"))

    def _file(self, rule: RuleView) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", rule.id)
        return self._dir() / f"aegis-{safe}.conf"

    def _bin(self) -> str:
        return getattr(settings, "POLICY_DNSMASQ_BIN", "dnsmasq") or "dnsmasq"

    def render(self, rule: RuleView) -> str:
        if rule.selector not in ("domain", "domain_suffix"):
            raise PolicyError("dns_sinkhole provider requires domain/domain_suffix selector")
        if rule.action not in ("sinkhole", "block"):
            raise PolicyError("dns_sinkhole provider requires action sinkhole|block and domain/domain_suffix selector")
        domain = rule.value.lower()
        if rule.action == "block":
            # dnsmasq local=/domain/ answers NXDOMAIN for the domain and all subdomains.
            return (
                f"# aegis policy {rule.id} action=block selector={rule.selector}\n"
                f"local=/{domain}/\n"
            )
        v4 = getattr(settings, "POLICY_DNSMASQ_SINKHOLE_IPV4", "0.0.0.0") or "0.0.0.0"  # nosec B104 - DNS answer
        v6 = getattr(settings, "POLICY_DNSMASQ_SINKHOLE_IPV6", "::") or "::"
        ipaddress.ip_address(v4)
        ipaddress.ip_address(v6)
        return (
            f"# aegis policy {rule.id} action=sinkhole selector={rule.selector}\n"
            f"address=/{domain}/{v4}\n"
            f"address=/{domain}/{v6}\n"
        )

    async def _run(self, argv: List[str]) -> Tuple[int, str]:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return 124, "command timed out"
        return proc.returncode or 0, (out or b"").decode("utf-8", "replace").strip()

    async def syntax_check(self, content: str) -> Tuple[bool, str]:
        fd, tmp = tempfile.mkstemp(prefix="aegis-dnsmasq-", suffix=".conf")
        os.close(fd)
        try:
            Path(tmp).write_text(content, encoding="utf-8")
            rc, out = await self._run([self._bin(), "--test", f"--conf-file={tmp}"])
            return rc == 0, out
        except FileNotFoundError:
            return False, f"dnsmasq binary not found: {self._bin()}"
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    async def _reload(self) -> Tuple[bool, str]:
        # dnsmasq does not re-read conf-dir on SIGHUP: reload means a service
        # restart (or a watcher, as in the lab compose service). If the
        # operator configured a restart argv (JSON list, no shell), run it.
        raw = (getattr(settings, "POLICY_DNSMASQ_RELOAD_CMD", "") or "").strip()
        if not raw:
            return True, "no reload command configured (watcher/restart applies the snippet)"
        try:
            argv = json.loads(raw)
        except ValueError as exc:
            return False, f"POLICY_DNSMASQ_RELOAD_CMD is not valid JSON argv: {exc}"
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
            return False, "POLICY_DNSMASQ_RELOAD_CMD must be a JSON list of strings"
        rc, out = await self._run(argv)
        if rc != 0:
            return False, f"dnsmasq reload command failed: {out}"
        return True, f"reload command executed ({argv[0]})"

    def dry_run(self, rule: RuleView) -> str:
        content = self.render(rule)
        path = self._file(rule)
        reload_cmd = (getattr(settings, "POLICY_DNSMASQ_RELOAD_CMD", "") or "").strip()
        reload_line = f"reload argv: {reload_cmd}" if reload_cmd else "# resolver restart/watcher applies the snippet"
        return (
            f"{self._bin()} --test --conf-file=/tmp/aegis-{rule.id}.conf\n"
            f"install -m 0644 /tmp/aegis-{rule.id}.conf {path}\n"
            f"{reload_line}\n"
            f"# {path}:\n{content.rstrip()}"
        )

    async def apply(self, rule: RuleView) -> ProviderResult:
        try:
            content = self.render(rule)
        except (PolicyError, ValueError) as exc:
            return ProviderResult("failed", str(exc))
        ok, out = await self.syntax_check(content)
        if not ok:
            return ProviderResult("failed", f"dnsmasq syntax check failed: {out}")
        dest = self._file(rule)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_suffix(".conf.tmp")
            tmp.write_text(content, encoding="utf-8")
            os.replace(tmp, dest)
        except OSError as exc:
            return ProviderResult("failed", f"cannot install dnsmasq snippet: {exc}")
        ok_reload, detail = await self._reload()
        if not ok_reload:
            return ProviderResult("failed", detail)
        return ProviderResult(
            "applied", f"installed {dest}; {detail}",
            ruleset_hash=ruleset_hash_text(content),
        )

    async def rollback(self, rule: RuleView, token: Optional[str] = None) -> ProviderResult:
        dest = self._file(rule)
        removed = False
        try:
            if dest.exists():
                dest.unlink()
                removed = True
        except OSError as exc:
            return ProviderResult("failed", f"cannot remove dnsmasq snippet: {exc}")
        ok_reload, detail = await self._reload()
        if not ok_reload:
            return ProviderResult("failed", detail)
        return ProviderResult("rolled_back", ("removed" if removed else "not present") + f"; {detail}")


# ── N3: pfSense REST API v2 ─────────────────────────────────────────────────

class PfsenseProvider:
    name = "pfsense"

    def _cfg(self) -> Tuple[str, str]:
        url = (getattr(settings, "POLICY_PFSENSE_URL", "") or "").rstrip("/")
        key = getattr(settings, "POLICY_PFSENSE_API_KEY", "") or ""
        return url, key

    def payload(self, rule: RuleView) -> Dict[str, Any]:
        if rule.action not in ("block", "allow"):
            raise PolicyError("pfsense provider accepts only action block or allow")
        if rule.scope == "both":
            raise PolicyError("pfsense provider requires scope ingress or egress")
        m = effective_match(rule)
        src = m.get("src_cidr") or "any"
        dst = m.get("dst_cidr") or "any"
        if src == "any" and dst == "any":
            raise PolicyError("pfsense rule has no source or destination; refusing an empty-match rule")
        ports = m.get("dst_ports") or []
        proto = str(m.get("proto") or "tcp").lower()
        v6 = False
        for c in (m.get("src_cidr"), m.get("dst_cidr")):
            if c and ipaddress.ip_network(c, strict=False).version == 6:
                v6 = True
        body: Dict[str, Any] = {
            "interface": getattr(settings, "POLICY_PFSENSE_INTERFACE", "wan") or "wan",
            "type": "block" if rule.action == "block" else "pass",
            "ipprotocol": "inet6" if v6 else "inet",
            "protocol": proto,
            "source": {"address": src},
            "destination": {"address": dst},
            "descr": f"aegis:{rule.id} ttl={rule.ttl_s}s",
        }
        if ports and proto in ("tcp", "udp"):
            body["destination"] = {"address": dst, "port": ",".join(str(p) for p in ports)}
        return body

    def dry_run(self, rule: RuleView) -> str:
        url, _ = self._cfg()
        body = json.dumps(self.payload(rule), separators=(",", ":"), sort_keys=True)
        base = url or "https://<POLICY_PFSENSE_URL>"
        return (
            f"POST {base}/api/v2/firewall/rules\n"
            f"X-API-Key: <redacted>\n"
            f"Content-Type: application/json\n{body}"
        )

    def _headers(self, key: str) -> Dict[str, str]:
        return {
            "X-API-Key": key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def apply(self, rule: RuleView) -> ProviderResult:
        url, key = self._cfg()
        try:
            body = self.payload(rule)
        except PolicyError as exc:
            return ProviderResult("failed", str(exc))
        if not url or not key:
            return ProviderResult("failed", "pfsense provider is not configured (POLICY_PFSENSE_URL/POLICY_PFSENSE_API_KEY)")
        timeout = float(getattr(settings, "POLICY_PFSENSE_TIMEOUT_S", 5.0) or 5.0)
        raw_body = json.dumps(body, separators=(",", ":"), sort_keys=True)
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(
                    f"{url}/api/v2/firewall/rules", headers=self._headers(key), content=raw_body,
                )
        except httpx.TimeoutException:
            return ProviderResult("failed", "pfsense request timed out; rollback token remains valid")
        except httpx.HTTPError as exc:
            return ProviderResult("failed", _redact(f"pfsense request failed: {exc}", key))
        if resp.status_code < 200 or resp.status_code >= 300:
            return ProviderResult(
                "failed",
                _redact(f"pfsense HTTP {resp.status_code}: {resp.text[:400]}", key),
            )
        tracker = None
        try:
            data = resp.json()
            if isinstance(data, dict):
                inner = data.get("data") if isinstance(data.get("data"), dict) else data
                tracker = inner.get("id") or inner.get("tracker") if isinstance(inner, dict) else None
        except ValueError:
            pass
        token = f"pf:{tracker}" if tracker else f"aegis:{rule.id}"
        return ProviderResult(
            "applied", f"pfsense rule created ({tracker or 'tracker not returned'})",
            ruleset_hash=ruleset_hash_text(raw_body), rollback_token=token,
        )

    async def rollback(self, rule: RuleView, token: Optional[str] = None) -> ProviderResult:
        url, key = self._cfg()
        if not url or not key:
            return ProviderResult("failed", "pfsense provider is not configured (POLICY_PFSENSE_URL/POLICY_PFSENSE_API_KEY)")
        timeout = float(getattr(settings, "POLICY_PFSENSE_TIMEOUT_S", 5.0) or 5.0)
        tok = token or rule.rollback_token or f"aegis:{rule.id}"
        headers = self._headers(key)
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                ids: List[str] = []
                if tok.startswith("pf:"):
                    ids = [tok[3:]]
                else:
                    r = await client.get(
                        f"{url}/api/v2/firewall/rules",
                        params={"descr": tok}, headers=headers,
                    )
                    if r.status_code >= 400:
                        return ProviderResult("failed", _redact(f"pfsense lookup HTTP {r.status_code}", key))
                    try:
                        data = r.json()
                    except ValueError:
                        data = []
                    rows = data.get("data", data) if isinstance(data, dict) else data
                    if isinstance(rows, list):
                        for row in rows:
                            if isinstance(row, dict) and str(row.get("descr", "")).startswith(tok):
                                rid = row.get("id") or row.get("tracker")
                                if rid is not None:
                                    ids.append(str(rid))
                if not ids:
                    return ProviderResult("rolled_back", "pfsense rule not present (already removed)")
                for rid in ids:
                    r = await client.delete(f"{url}/api/v2/firewall/rules/{rid}", headers=headers)
                    if r.status_code >= 400:
                        return ProviderResult("failed", _redact(f"pfsense delete HTTP {r.status_code}", key))
        except httpx.TimeoutException:
            return ProviderResult("failed", "pfsense rollback timed out")
        except httpx.HTTPError as exc:
            return ProviderResult("failed", _redact(f"pfsense rollback failed: {exc}", key))
        return ProviderResult("rolled_back", f"pfsense rule removed ({len(ids)})")


# ── N3: AWS security group (EC2 Query API, SigV4) ───────────────────────────

def _aws_sign(key: Any, msg: str) -> bytes:
    raw = key if isinstance(key, bytes) else str(key).encode("utf-8")
    return hmac.new(raw, msg.encode("utf-8"), hashlib.sha256).digest()


class AwsSgProvider:
    name = "aws_sg"

    def _cfg(self) -> Dict[str, str]:
        region = getattr(settings, "POLICY_AWS_REGION", "") or ""
        endpoint = (getattr(settings, "POLICY_AWS_ENDPOINT", "") or "").rstrip("/")
        if not endpoint:
            endpoint = f"https://ec2.{region}.amazonaws.com" if region else ""
        return {
            "region": region,
            "endpoint": endpoint,
            "access_key": getattr(settings, "POLICY_AWS_ACCESS_KEY_ID", "") or "",
            "secret_key": getattr(settings, "POLICY_AWS_SECRET_ACCESS_KEY", "") or "",
            "session_token": getattr(settings, "POLICY_AWS_SESSION_TOKEN", "") or "",
            "sg_id": getattr(settings, "POLICY_AWS_SG_ID", "") or "",
        }

    def _params(self, rule: RuleView, action_name: str) -> List[Tuple[str, str]]:
        if rule.action != "allow":
            raise PolicyError(ERR_AWS_ALLOW_ONLY)
        if rule.scope not in ("ingress", "egress"):
            raise PolicyError("aws_sg provider requires scope ingress or egress")
        m = effective_match(rule)
        cidr = m.get("src_cidr") if rule.scope == "ingress" else m.get("dst_cidr")
        if not cidr:
            raise PolicyError(f"aws_sg {rule.scope} requires match.{'src_cidr' if rule.scope == 'ingress' else 'dst_cidr'}")
        net = ipaddress.ip_network(cidr, strict=False)
        proto = str(m.get("proto") or "tcp").lower()
        ports = m.get("dst_ports") or []
        if proto in ("tcp", "udp") and not ports:
            raise PolicyError("aws_sg requires dst_ports for tcp/udp")
        if proto == "icmp":
            ports = [None]  # no ports
        wire_proto = "icmpv6" if proto == "icmp" and net.version == 6 else proto
        range_key = "Ipv6Ranges" if net.version == 6 else "IpRanges"
        cidr_key = "CidrIpv6" if net.version == 6 else "CidrIp"
        cfg = self._cfg()
        params: List[Tuple[str, str]] = [
            ("Action", action_name),
            ("Version", "2016-11-15"),
            ("GroupId", cfg["sg_id"]),
        ]
        for i, port in enumerate(ports or [None], 1):
            base = f"IpPermissions.{i}"
            params.append((f"{base}.IpProtocol", wire_proto))
            if port is not None:
                params.append((f"{base}.FromPort", str(port)))
                params.append((f"{base}.ToPort", str(port)))
            params.append((f"{base}.{range_key}.1.{cidr_key}", str(net)))
            params.append((f"{base}.{range_key}.1.Description", f"aegis:{rule.id}"))
        return params

    def _action_for(self, rule: RuleView) -> Tuple[str, str]:
        suffix = "SecurityGroupIngress" if rule.scope == "ingress" else "SecurityGroupEgress"
        return ("Authorize" + suffix), ("Revoke" + suffix)

    def _request_parts(self, rule: RuleView, action_name: str) -> Tuple[str, str, bytes, Dict[str, str]]:
        cfg = self._cfg()
        if not cfg["endpoint"] or not cfg["region"] or not cfg["access_key"] or not cfg["secret_key"] or not cfg["sg_id"]:
            raise PolicyError("aws_sg provider is not configured (POLICY_AWS_REGION/ACCESS_KEY/SECRET_KEY/POLICY_AWS_SG_ID)")
        params = sorted(self._params(rule, action_name))
        body = urllib.parse.urlencode(params, quote_via=urllib.parse.quote).encode("utf-8")
        endpoint = cfg["endpoint"]
        parsed = urllib.parse.urlsplit(endpoint)
        host = parsed.netloc
        now = _dt.datetime.now(_dt.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        datestamp = now.strftime("%Y%m%d")
        region = cfg["region"]
        headers = {
            "content-type": "application/x-www-form-urlencoded; charset=utf-8",
            "host": host,
            "x-amz-date": amz_date,
        }
        if cfg["session_token"]:
            headers["x-amz-security-token"] = cfg["session_token"]
        signed_headers = ";".join(sorted(headers))
        canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
        payload_hash = hashlib.sha256(body).hexdigest()
        path = parsed.path or "/"
        canonical_request = "\n".join([
            "POST", path, "", canonical_headers, signed_headers, payload_hash,
        ])
        scope = f"{datestamp}/{region}/ec2/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256", amz_date, scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ])
        k_date = _aws_sign("AWS4" + cfg["secret_key"], datestamp)
        k_region = _aws_sign(k_date, region)
        k_service = _aws_sign(k_region, "ec2")
        k_signing = _aws_sign(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={cfg['access_key']}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        return endpoint + path, body.decode("utf-8"), body, headers

    def dry_run(self, rule: RuleView) -> str:
        action_name, _ = self._action_for(rule)
        try:
            url, body_text, _, _ = self._request_parts(rule, action_name)
        except PolicyError:
            cfg = self._cfg()
            params = self._params(rule, action_name)
            url = (cfg["endpoint"] or "https://ec2.<POLICY_AWS_REGION>.amazonaws.com") + "/"
            body_text = urllib.parse.urlencode(sorted(params), quote_via=urllib.parse.quote)
        return (
            f"POST {url}\n"
            f"Content-Type: application/x-www-form-urlencoded\n"
            f"X-Amz-Date: <signed at apply>\n"
            f"Authorization: AWS4-HMAC-SHA256 Credential=<POLICY_AWS_ACCESS_KEY_ID>/<date>/<region>/ec2/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=<computed at apply>\n"
            f"{body_text}"
        )

    async def apply(self, rule: RuleView) -> ProviderResult:
        authorize, _ = self._action_for(rule)
        try:
            url, _, body, headers = self._request_parts(rule, authorize)
        except PolicyError as exc:
            return ProviderResult("failed", str(exc))
        cfg = self._cfg()
        timeout = float(getattr(settings, "POLICY_AWS_TIMEOUT_S", 5.0) or 5.0)
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(url, headers=headers, content=body)
        except httpx.TimeoutException:
            return ProviderResult("failed", "aws_sg request timed out; rollback token remains valid")
        except httpx.HTTPError as exc:
            return ProviderResult("failed", _redact(f"aws_sg request failed: {exc}", cfg["secret_key"]))
        if resp.status_code < 200 or resp.status_code >= 300:
            return ProviderResult(
                "failed",
                _redact(f"aws_sg HTTP {resp.status_code}: {resp.text[:400]}", cfg["secret_key"]),
            )
        return ProviderResult(
            "applied", f"aws_sg rule created in {cfg['sg_id']}",
            ruleset_hash=ruleset_hash_text(body.decode("utf-8")), rollback_token=f"aws:{rule.id}",
        )

    async def rollback(self, rule: RuleView, token: Optional[str] = None) -> ProviderResult:
        _, revoke = self._action_for(rule)
        try:
            url, _, body, headers = self._request_parts(rule, revoke)
        except PolicyError as exc:
            return ProviderResult("failed", str(exc))
        cfg = self._cfg()
        timeout = float(getattr(settings, "POLICY_AWS_TIMEOUT_S", 5.0) or 5.0)
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(url, headers=headers, content=body)
        except httpx.TimeoutException:
            return ProviderResult("failed", "aws_sg rollback timed out")
        except httpx.HTTPError as exc:
            return ProviderResult("failed", _redact(f"aws_sg rollback failed: {exc}", cfg["secret_key"]))
        if resp.status_code < 200 or resp.status_code >= 300:
            detail = _redact(f"aws_sg revoke HTTP {resp.status_code}: {resp.text[:400]}", cfg["secret_key"])
            # Revoke of a never-created rule can return an error; treat explicit
            # "not found" as already rolled back.
            if "NotFound" in resp.text or "InvalidPermission.NotFound" in resp.text:
                return ProviderResult("rolled_back", "aws_sg rule not present")
            return ProviderResult("failed", detail)
        return ProviderResult("rolled_back", "aws_sg rule revoked")


def get_provider(name: str) -> Any:
    if name == "nftables":
        return NftablesProvider()
    if name == "dns_sinkhole":
        return DnsSinkholeProvider()
    if name == "pfsense":
        return PfsenseProvider()
    if name == "aws_sg":
        return AwsSgProvider()
    if name == "aegis_agent":
        from app.services.policy.aegis_agent import AegisAgentProvider
        return AegisAgentProvider()
    raise PolicyError(f"unknown provider {name!r}")
