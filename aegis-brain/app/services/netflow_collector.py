"""WS-NF collector: NetFlow v5/v9 + IPFIX ingestion (R0 §8).

The collector is a Brain-side UDP listener for routers that cannot run
the agent. Plain NetFlow is unsigned: the source ACL below is the
authentication boundary, and anything outside it is dropped and
counted — never parsed. Accepted flows are mapped onto the frozen
NETWORK_FLOW shape (sensor=netflow, exporter identity attached) and
handed to a sink. The sink is storage; until WS-A lands flow storage
the default sink only counts, so a deployment can run the collector
in observe mode without pretending flows were stored.
"""
from __future__ import annotations

import asyncio
import ipaddress
import struct
import time
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

from app.core.logging import get_logger
from app.core.metrics import inc

logger = get_logger(__name__)

MAX_TEMPLATES_PER_EXPORTER = 1024
MAX_TEMPLATES_TOTAL = 4096
DEDUP_WINDOW_SECONDS = 120.0
RATE_CAP_PER_EXPORTER = 50000  # flows/s per exporter (R0 §8)

_PROTO_NAMES = {6: "tcp", 17: "udp", 1: "icmp"}


class TemplateCache:
    """Template store with the R0 bounds; overflow drops, never evicts silently."""

    def __init__(self) -> None:
        self._by_key: dict[tuple[str, int], list[tuple[int, int]]] = {}

    def put(self, exporter: str, template_id: int, fields: list[tuple[int, int]]) -> bool:
        per_exporter = sum(1 for (e, _t) in self._by_key if e == exporter)
        if (exporter, template_id) not in self._by_key:
            if per_exporter >= MAX_TEMPLATES_PER_EXPORTER or len(self._by_key) >= MAX_TEMPLATES_TOTAL:
                inc("aegis_netflow_dropped_total", 1, 'reason="template_cap"')
                return False
        self._by_key[(exporter, template_id)] = fields
        return True

    def get(self, exporter: str, template_id: int) -> Optional[list[tuple[int, int]]]:
        return self._by_key.get((exporter, template_id))


class Dedup:
    """Replay suppression by (exporter, seq, sysUpTime) in a 120 s window."""

    def __init__(self) -> None:
        self._seen: dict[tuple, float] = {}

    def seen_before(self, key: tuple, now: float) -> bool:
        if key in self._seen:
            inc("aegis_netflow_duplicates_total", 1)
            return True
        self._seen[key] = now
        return False

    def sweep(self, now: float) -> None:
        stale = [k for k, ts in self._seen.items() if now - ts > DEDUP_WINDOW_SECONDS]
        for k in stale:
            del self._seen[k]


class RateGate:
    """Per-exporter flow/s cap: excess datagrams drop counted."""

    def __init__(self, cap: int = RATE_CAP_PER_EXPORTER) -> None:
        self._cap = cap
        self._windows: dict[str, tuple[float, int]] = {}

    def allow(self, exporter: str, count: int, now: float) -> bool:
        start, used = self._windows.get(exporter, (now, 0))
        if now - start >= 1.0:
            start, used = now, 0
        used += count
        self._windows[exporter] = (start, used)
        return used <= self._cap


def _flow_event(*, exporter: str, src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                proto_num: int, packets: int, octets: int, first_sysuptime_ms: int,
                sysuptime_ms: int, packet_time: datetime) -> Optional[dict]:
    proto = _PROTO_NAMES.get(proto_num)
    if proto is None:
        inc("aegis_netflow_dropped_total", 1, 'reason="bad_record"')
        return None
    # Flow start/end are relative to sysUpTime; packet_time anchors them.
    from datetime import timedelta
    start = packet_time - timedelta(milliseconds=max(0, sysuptime_ms - first_sysuptime_ms))
    return {
        "agent_id": f"netflow:{exporter}"[:64],
        "timestamp": packet_time,
        "event_type": "NETWORK_FLOW",
        "hostname": exporter,
        "flow_id": "",
        "src_ip": src_ip,
        "src_port": int(src_port),
        "dst_ip": dst_ip,
        "dst_port": int(dst_port),
        "flow_proto": proto,
        "direction": "unknown",
        "flow_state": "closed",
        "flow_bytes": int(octets),
        "flow_packets": int(packets),
        "flow_sensor": "netflow",
        "flow_exporter": exporter,
        "flow_truncated": False,
        "_flow_start": start,
    }


_V5_RECORD = struct.Struct(">IIIHHIIIIHHBBBBHHBBH")


def parse_v5(datagram: bytes, exporter: str) -> tuple[list[dict], int]:
    """Parse one NetFlow v5 datagram. Returns (events, flow_sequence)."""
    if len(datagram) < 24:
        raise ValueError("short v5 header")
    version, count, sysuptime, _unix_secs, _nsecs, seq = struct.unpack_from(">HHIIII", datagram, 0)
    if version != 5:
        raise ValueError(f"not v5: {version}")
    packet_time = datetime.now(timezone.utc)
    events: list[dict] = []
    offset = 24
    for _ in range(count):
        if offset + 48 > len(datagram):
            break
        (src, dst, _nh, _inp, _outp, dpkts, doctets, dfirst, _dlast,
         sport, dport, _pad1, _flags, proto, _tos, _srcas, _dstas,
         _smask, _dmask, _pad2) = _V5_RECORD.unpack_from(datagram, offset)  # noqa: E501
        offset += 48
        ev = _flow_event(
            exporter=exporter,
            src_ip=str(ipaddress.IPv4Address(src)), dst_ip=str(ipaddress.IPv4Address(dst)),
            src_port=sport, dst_port=dport, proto_num=proto,
            packets=dpkts, octets=doctets, first_sysuptime_ms=int(dfirst),
            sysuptime_ms=int(sysuptime), packet_time=packet_time)
        if ev is not None:
            events.append(ev)
    return events, int(seq)


# Field-id maps differ between NetFlow v9 (RFC 3954) and IPFIX (IANA
# Information Elements renumbered several fields). Both are supported,
# selected by the datagram version. The v9 field 4 ambiguity (input
# interface, 2 bytes, vs protocol, 1 byte) is resolved by its length.
_FIELD_MAP_V9 = {
    1: "src_ip", 2: "dst_ip", 6: "packets", 7: "octets",
}
_FIELD_MAP_IPFIX = {
    8: "src_ip", 12: "dst_ip", 1: "octets", 2: "packets",
    4: "protocol", 7: "src_port", 11: "destination_port",
}


def _int_field(raw: bytes) -> int:
    return int.from_bytes(raw, "big") if raw else 0


def _ip_field(raw: bytes) -> str:
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw))
    if len(raw) == 16:
        return str(ipaddress.IPv6Address(raw))
    return ""


def parse_v9(datagram: bytes, exporter: str, cache: TemplateCache) -> list[dict]:
    """Parse NetFlow v9 / IPFIX datagrams against the template cache."""
    if len(datagram) < 20:
        raise ValueError("short v9 header")
    version, count = struct.unpack_from(">HH", datagram, 0)
    if version not in (9, 10):
        raise ValueError(f"not v9/IPFIX: {version}")
    sysuptime = struct.unpack_from(">I", datagram, 4)[0]
    packet_time = datetime.now(timezone.utc)
    events: list[dict] = []
    offset = 20
    for _ in range(count):
        if offset + 4 > len(datagram):
            break
        flowset_id, length = struct.unpack_from(">HH", datagram, offset)
        if length < 4 or offset + length > len(datagram):
            break
        body = datagram[offset + 4:offset + length]
        if flowset_id in (0, 1):  # template / options template
            pos = 0
            while pos + 4 <= len(body):
                template_id, field_count = struct.unpack_from(">HH", body, pos)
                pos += 4
                fields: list[tuple[int, int]] = []
                ok = True
                for _ in range(field_count):
                    if pos + 4 > len(body):
                        ok = False
                        break
                    ftype, flen = struct.unpack_from(">HH", body, pos)
                    pos += 4
                    fields.append((ftype, flen))
                if ok and template_id > flowset_id:
                    cache.put(exporter, template_id, fields)
            offset += length
            continue
        template = cache.get(exporter, flowset_id)
        if template is None:
            inc("aegis_netflow_dropped_total", 1, 'reason="unknown_template"')
            offset += length
            continue
        record_len = sum(flen for _t, flen in template)
        if record_len <= 0:
            offset += length
            continue
        pos = 0
        while pos + record_len <= len(body):
            record = body[pos:pos + record_len]
            pos += record_len
            values: dict[str, object] = {}
            cursor = 0
            field_map = _FIELD_MAP_IPFIX if version == 10 else _FIELD_MAP_V9
            for ftype, flen in template:
                raw = record[cursor:cursor + flen]
                cursor += flen
                if version == 9 and ftype == 4 and flen == 1:
                    values["protocol"] = _int_field(raw)
                    continue
                name = field_map.get(ftype)
                if name == "src_ip":
                    values["src_ip"] = _ip_field(raw)
                elif name == "dst_ip":
                    values["dst_ip"] = _ip_field(raw)
                elif name == "protocol":
                    values["protocol"] = _int_field(raw)
                elif name == "src_port":
                    values["sport"] = _int_field(raw)
                elif name in ("dst_port", "destination_port"):
                    values["dport"] = _int_field(raw)
                elif name == "protocol":
                    values["protocol"] = _int_field(raw)
                elif name == "packets":
                    values["packets"] = _int_field(raw)
                elif name == "octets":
                    values["octets"] = _int_field(raw)
            ev = _flow_event(
                exporter=exporter,
                src_ip=str(values.get("src_ip", "")), dst_ip=str(values.get("dst_ip", "")),
                src_port=int(values.get("sport", 0)), dst_port=int(values.get("dport", 0)),
                proto_num=int(values.get("protocol", 0)),
                packets=int(values.get("packets", 0)), octets=int(values.get("octets", 0)),
                first_sysuptime_ms=int(sysuptime), sysuptime_ms=int(sysuptime),
                packet_time=packet_time)
            if ev is not None:
                events.append(ev)
        offset += length
    return events


class Collector:
    """ACL-gated collector core. `sink` receives one dict per flow."""

    def __init__(self, allowed_sources: Iterable[str],
                 sink: Optional[Callable[[dict], None]] = None,
                 rate_cap: int = RATE_CAP_PER_EXPORTER) -> None:
        self._allowed = {str(ipaddress.ip_address(s.strip())) for s in allowed_sources if s.strip()}
        self._sink = sink or (lambda ev: None)
        self._templates = TemplateCache()
        self._dedup = Dedup()
        self._rate = RateGate(rate_cap)
        self.accepted = 0
        self.dropped_acl = 0

    def handle_datagram(self, data: bytes, source_ip: str, now: Optional[float] = None) -> int:
        """Feed one datagram; returns flows handed to the sink."""
        now = time.time() if now is None else now
        try:
            src = str(ipaddress.ip_address(source_ip))
        except ValueError:
            src = source_ip
        if src not in self._allowed:
            self.dropped_acl += 1
            inc("aegis_netflow_dropped_total", 1, 'reason="acl"')
            return 0
        if len(data) < 4:
            inc("aegis_netflow_dropped_total", 1, 'reason="bad_record"')
            return 0
        version = struct.unpack_from(">H", data, 0)[0]
        try:
            if version == 5:
                events, seq = parse_v5(data, src)
                sysuptime = struct.unpack_from(">I", data, 4)[0]
                if self._dedup.seen_before((src, seq, sysuptime), now):
                    return 0
            elif version in (9, 10):
                events = parse_v9(data, src, self._templates)
                seq = struct.unpack_from(">I", data, 12)[0] & 0xFFFF
                if self._dedup.seen_before((src, version, seq, len(events)), now):
                    return 0
            else:
                inc("aegis_netflow_dropped_total", 1, 'reason="bad_record"')
                return 0
        except (ValueError, struct.error) as exc:
            logger.debug("netflow parse drop: %s", exc)
            inc("aegis_netflow_dropped_total", 1, 'reason="bad_record"')
            return 0
        if not self._rate.allow(src, len(events), now):
            inc("aegis_netflow_dropped_total", 1, 'reason="rate"')
            return 0
        for ev in events:
            start = ev.pop("_flow_start")
            ev["flow_id"] = _stable_flow_id(ev, start)
            self._sink(ev)
            self.accepted += 1
        return len(events)


def _stable_flow_id(ev: dict, start: datetime) -> str:
    import hashlib
    key = f"{ev['flow_proto']}|{ev['src_ip']}|{ev['src_port']}|{ev['dst_ip']}|{ev['dst_port']}|{int(start.timestamp())}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class _Endpoint(asyncio.DatagramProtocol):
    def __init__(self, collector: Collector) -> None:
        self._collector = collector
        self._transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport):  # type: ignore[override]
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        source_ip = addr[0] if addr else ""
        self._collector.handle_datagram(data, source_ip)


async def serve(collector: Collector, host: str, port: int) -> asyncio.AbstractEventTransport:
    loop = asyncio.get_running_loop()
    transport, _protocol = await loop.create_datagram_endpoint(
        lambda: _Endpoint(collector), local_addr=(host, port))
    return transport  # type: ignore[return-value]


class DBSink:
    """Bounded async sink: Collector (sync) -> queue -> batched DB inserts.

    The datagram path never awaits the database. A full queue drops
    counted (`queue_full`), the same declared-overflow rule as the
    command queue; batches commit once per drain window.
    """

    def __init__(self, max_queue: int = 8192) -> None:
        self._queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=max_queue)
        self.dropped = 0

    def sink(self, ev: dict) -> None:
        try:
            self._queue.put_nowait(ev)
        except asyncio.QueueFull:
            self.dropped += 1
            inc("aegis_netflow_dropped_total", 1, 'reason="queue_full"')

    async def run(self) -> None:
        from app.database.connection import AsyncSessionLocal
        from app.database.models import FlowRecord

        while True:
            first = await self._queue.get()
            batch = [first]
            try:
                while len(batch) < 100:
                    batch.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                pass
            try:
                async with AsyncSessionLocal() as db:
                    for ev in batch:
                        db.add(FlowRecord(
                            agent_id=ev.get("agent_id", "")[:64],
                            exporter=ev.get("flow_exporter"),
                            flow_id=ev.get("flow_id"),
                            timestamp=ev.get("timestamp"),
                            src_ip=ev.get("src_ip"), src_port=ev.get("src_port"),
                            dst_ip=ev.get("dst_ip"), dst_port=ev.get("dst_port"),
                            flow_proto=ev.get("flow_proto"), direction=ev.get("direction"),
                            flow_state=ev.get("flow_state"),
                            flow_bytes=ev.get("flow_bytes"), flow_packets=ev.get("flow_packets"),
                            owner_process=ev.get("owner_process"), dns_qname=ev.get("dns_qname"),
                            flow_sensor=ev.get("flow_sensor"),
                            flow_truncated=bool(ev.get("flow_truncated")),
                        ))
                    await db.commit()
            except Exception:
                logger.exception("netflow DB sink batch failed (%d flows)", len(batch))
                inc("aegis_netflow_dropped_total", len(batch), 'reason="db_error"')
            finally:
                for _ in batch:
                    self._queue.task_done()
