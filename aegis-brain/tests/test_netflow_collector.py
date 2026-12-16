"""WS-NF collector tests: v5/v9/IPFIX parsing, ACL, dedup, live UDP."""
import asyncio
import ipaddress
import socket
import struct

from app.services.netflow_collector import Collector, _V5_RECORD, serve


def v5_record(src="10.0.0.5", dst="203.0.113.10", sport=51244, dport=443,
              proto=6, packets=12, octets=4096):
    return _V5_RECORD.pack(
        int(ipaddress.IPv4Address(src)), int(ipaddress.IPv4Address(dst)), 0,
        1, 2, packets, octets, 1000, 2000,
        sport, dport, 0, 0x18, proto, 0, 64512, 64512, 24, 24, 0)


def v5_datagram(seq=41, records=None):
    records = records or [v5_record()]
    header = struct.pack(">HHIIIIHH", 5, len(records), 100000, 1705272000, 0, seq, 1, 0)
    return header + b"".join(records)


def ipfix_datagrams():
    fields = [(8, 4), (12, 4), (4, 1), (7, 2), (11, 2), (2, 4), (1, 8)]
    template_body = struct.pack(">HH", 256, len(fields)) + b"".join(
        struct.pack(">HH", t, l) for t, l in fields)
    template_set = struct.pack(">HH", 0, 4 + len(template_body)) + template_body
    record = (ipaddress.IPv4Address("10.0.0.9").packed
              + ipaddress.IPv4Address("198.51.100.7").packed
              + bytes([17])
              + struct.pack(">HH", 53111, 53)
              + struct.pack(">I", 1)
              + struct.pack(">Q", 140))
    data_set = struct.pack(">HH", 256, 4 + len(record)) + record
    body1 = template_set
    header1 = struct.pack(">HHIIII", 10, 1, 100000, 1705272000, 1, 7)
    header2 = struct.pack(">HHIIII", 10, 1, 100500, 1705272001, 2, 7)
    return header1 + body1, header2 + data_set


def test_v5_record_size_is_48():
    assert _V5_RECORD.size == 48


def test_v5_parse_and_map():
    got = []
    c = Collector(["192.0.2.1"], sink=got.append)
    n = c.handle_datagram(v5_datagram(), "192.0.2.1")
    assert n == 1
    ev = got[0]
    assert ev["event_type"] == "NETWORK_FLOW"
    assert ev["src_ip"] == "10.0.0.5" and ev["dst_ip"] == "203.0.113.10"
    assert ev["src_port"] == 51244 and ev["dst_port"] == 443
    assert ev["flow_proto"] == "tcp" and ev["flow_sensor"] == "netflow"
    assert ev["flow_exporter"] == "192.0.2.1"
    assert ev["flow_bytes"] == 4096 and ev["flow_packets"] == 12
    assert ev["flow_id"] and "owner_process" not in ev


def test_acl_drops_unlisted_source():
    got = []
    c = Collector(["192.0.2.1"], sink=got.append)
    assert c.handle_datagram(v5_datagram(), "198.51.100.99") == 0
    assert got == [] and c.dropped_acl == 1


def test_dedup_replay_stores_once():
    got = []
    c = Collector(["192.0.2.1"], sink=got.append)
    data = v5_datagram()
    assert c.handle_datagram(data, "192.0.2.1") == 1
    assert c.handle_datagram(data, "192.0.2.1") == 0
    assert len(got) == 1


def test_ipfix_template_then_data():
    got = []
    c = Collector(["192.0.2.1"], sink=got.append)
    template_dgram, data_dgram = ipfix_datagrams()
    assert c.handle_datagram(template_dgram, "192.0.2.1") == 0  # template only
    assert c.handle_datagram(data_dgram, "192.0.2.1") == 1
    ev = got[0]
    assert ev["src_ip"] == "10.0.0.9" and ev["dst_ip"] == "198.51.100.7"
    assert ev["flow_proto"] == "udp" and ev["dst_port"] == 53
    assert ev["flow_packets"] == 1 and ev["flow_bytes"] == 140


def test_bad_proto_dropped_counted():
    got = []
    c = Collector(["192.0.2.1"], sink=got.append)
    bad = v5_datagram(records=[v5_record(proto=47)])  # GRE: no mapping
    assert c.handle_datagram(bad, "192.0.2.1") == 0
    assert got == []


def test_live_udp_socket_roundtrip():
    got = []
    c = Collector(["127.0.0.1"], sink=got.append)

    async def run():
        transport = await serve(c, "127.0.0.1", 0)
        port = transport.get_extra_info("sockname")[1]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(v5_datagram(seq=99), ("127.0.0.1", port))
            for _ in range(100):
                if c.accepted:
                    break
                await asyncio.sleep(0.05)
        finally:
            sock.close()
            transport.close()

    asyncio.run(run())
    assert c.accepted == 1
    assert got[0]["flow_exporter"] == "127.0.0.1"
