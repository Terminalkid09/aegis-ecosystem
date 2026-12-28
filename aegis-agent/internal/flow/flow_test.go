package flow

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

func recTuple(proto, src string, sport int, dst string, dport int) Record {
	return Record{Proto: proto, SrcIP: src, SrcPort: sport, DstIP: dst, DstPort: dport,
		Sensor: SensorProc, State: StateEstablished, Packets: 2, Bytes: 500}
}

func TestTableExpiresByProtocolTimeout(t *testing.T) {
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	tb.Observe(recTuple("udp", "10.0.0.1", 53, "8.8.8.8", 53), t0)
	tb.Tick(t0.Add(59 * time.Second))
	if len(emitted) != 0 {
		t.Fatalf("udp expired early: %+v", emitted)
	}
	tb.Tick(t0.Add(61 * time.Second))
	if len(emitted) != 1 || emitted[0].State != StateExpired {
		t.Fatalf("udp expiry = %+v, want one expired", emitted)
	}
}

func TestTableEvictsOldestAtCapWithTruncation(t *testing.T) {
	var emitted []Record
	tb := NewTable(2, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	tb.Observe(recTuple("tcp", "10.0.0.1", 1001, "10.0.0.2", 80), t0)
	tb.Observe(recTuple("tcp", "10.0.0.1", 1002, "10.0.0.2", 80), t0.Add(time.Second))
	tb.Observe(recTuple("tcp", "10.0.0.1", 1003, "10.0.0.2", 80), t0.Add(2*time.Second))
	if len(emitted) != 1 || !emitted[0].Truncated || emitted[0].SrcPort != 1001 {
		t.Fatalf("eviction = %+v, want oldest truncated", emitted)
	}
	if got := tb.Stats().Evicted; got != 1 {
		t.Fatalf("evicted counter = %d, want 1", got)
	}
	if tb.Stats().Active != 2 {
		t.Fatalf("active = %d, want cap 2", tb.Stats().Active)
	}
}

func TestTableReverseLegMergesIntoOneEntry(t *testing.T) {
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	fwd := recTuple("tcp", "10.0.0.1", 4000, "10.0.0.2", 443)
	fwd.Incremental = true
	rev := recTuple("tcp", "10.0.0.2", 443, "10.0.0.1", 4000)
	rev.Incremental = true
	tb.Observe(fwd, t0)
	tb.Observe(rev, t0)
	if tb.Stats().Active != 1 {
		t.Fatalf("reverse leg created a second entry: active=%d", tb.Stats().Active)
	}
}

func TestSnapshotClosesVanishedFlows(t *testing.T) {
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	live := recTuple("tcp", "10.0.0.1", 4000, "10.0.0.2", 443)
	tb.ObserveSnapshot([]Record{live}, t0, 5*time.Second)
	// Next snapshot: tuple gone; after two poll intervals it closes.
	tb.ObserveSnapshot(nil, t0.Add(5*time.Second), 5*time.Second)
	if len(emitted) != 0 {
		t.Fatalf("closed after one missing poll: %+v", emitted)
	}
	tb.ObserveSnapshot(nil, t0.Add(11*time.Second), 5*time.Second)
	if len(emitted) != 1 || emitted[0].State != StateClosed {
		t.Fatalf("vanish close = %+v, want one closed", emitted)
	}
}

func TestSamplerAdmitsCeilingThenSamples(t *testing.T) {
	s := NewSampler(2)
	t0 := time.Unix(1700000000, 0)
	allowed := 0
	for i := 0; i < 10; i++ {
		if s.Allow(t0) {
			allowed++
		}
	}
	if allowed < 2 || allowed > 5 {
		t.Fatalf("allowed = %d of 10 with ceiling 2, want sampling between 2 and 5", allowed)
	}
	if s.Sampled == 0 {
		t.Fatal("sampled counter stayed zero above ceiling")
	}
	// Next window under ceiling: everything admitted again eventually.
	if !s.Allow(t0.Add(2 * time.Second)) {
		t.Fatal("first new flow of a fresh window was sampled")
	}
}

func TestToEventCarriesFrozenShapeAndStableID(t *testing.T) {
	start := time.Unix(1700000000, 0)
	r := recTuple("tcp", "10.0.0.1", 4000, "10.0.0.2", 443)
	r.firstSeenAt = start
	ev := r.ToEvent("a1", "host", "linux", "dev", start)
	if ev.EventType != "NETWORK_FLOW" || ev.FlowID == "" || ev.FlowProto != "tcp" ||
		ev.SrcPort != 4000 || ev.FlowState != StateEstablished {
		t.Fatalf("event = %+v", ev)
	}
	again := r.ToEvent("a1", "host", "linux", "dev", start)
	if again.FlowID != ev.FlowID {
		t.Fatalf("flow id unstable: %s vs %s", ev.FlowID, again.FlowID)
	}
	if ev.FlowSensor != SensorProc || ev.Direction != DirUnknown {
		t.Fatalf("defaults lost: sensor=%q dir=%q", ev.FlowSensor, ev.Direction)
	}
}

func TestParseNfConntrack(t *testing.T) {
	content := "tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=203.0.113.10 sport=51244 dport=443 packets=12 bytes=4096 src=203.0.113.10 dst=10.0.0.5 sport=443 dport=51244 packets=10 bytes=2048 [ASSURED] mark=0 zone=0 use=2\n" +
		"udp      17 59 src=10.0.0.5 dst=8.8.8.8 sport=53111 dport=53 packets=1 bytes=74 src=8.8.8.8 dst=10.0.0.5 sport=53 dport=53111 packets=1 bytes=140\n"
	recs := ParseNfConntrack(content)
	if len(recs) != 2 {
		t.Fatalf("records = %+v", recs)
	}
	tcp := recs[0]
	if tcp.SrcIP != "10.0.0.5" || tcp.DstPort != 443 || tcp.Packets != 22 || tcp.Bytes != 6144 || tcp.State != StateEstablished {
		t.Fatalf("tcp record = %+v, want both legs summed (22 pkts, 6144 bytes)", tcp)
	}
	if recs[1].Proto != "udp" || recs[1].DstIP != "8.8.8.8" || recs[1].Packets != 2 || recs[1].Bytes != 214 {
		t.Fatalf("udp record = %+v, want both legs summed", recs[1])
	}
}

func TestParseProcNet(t *testing.T) {
	// 0100000A little-endian = 10.0.0.1; port C001 hex = 49153... use 01BB=443.
	content := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100000A:9C40 0200000A:01BB 01 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0\n" +
		"   1: 0100000A:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346 1 00000000 100 0 0 10 0\n"
	recs := ParseProcNet(content, "tcp")
	if len(recs) != 1 {
		t.Fatalf("records = %+v (LISTEN must be skipped)", recs)
	}
	if recs[0].SrcIP != "10.0.0.1" || recs[0].SrcPort != 0x9C40 || recs[0].DstIP != "10.0.0.2" || recs[0].DstPort != 443 {
		t.Fatalf("record = %+v", recs[0])
	}
}

func buildFrame(proto byte, flags byte) []byte {
	frame := make([]byte, 14+20+20)
	copy(frame[0:6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(40))
	ip[9] = proto
	copy(ip[12:16], []byte{10, 0, 0, 1})
	copy(ip[16:20], []byte{10, 0, 0, 2})
	th := ip[20:]
	binary.BigEndian.PutUint16(th[0:2], 40000)
	binary.BigEndian.PutUint16(th[2:4], 443)
	if proto == 6 {
		th[13] = flags
	}
	return frame
}

func TestParseFrameTCPAndUDP(t *testing.T) {
	rec, flags, ok := ParseFrame(buildFrame(6, FlagSYN|FlagACK))
	if !ok || rec.Proto != "tcp" || rec.SrcPort != 40000 || flags&FlagSYN == 0 {
		t.Fatalf("tcp frame = %+v flags=%d ok=%v", rec, flags, ok)
	}
	_, _, ok = ParseFrame(buildFrame(17, 0))
	if !ok {
		t.Fatal("udp frame rejected")
	}
	fin := buildFrame(6, FlagFIN|FlagACK)
	rec, _, ok = ParseFrame(fin)
	if !ok || !rec.FinSeen || rec.CloseSeen {
		t.Fatalf("FIN frame = %+v ok=%v, want FinSeen half-close only", rec, ok)
	}
	rst := buildFrame(6, FlagRST|FlagACK)
	rec, _, ok = ParseFrame(rst)
	if !ok || !rec.CloseSeen {
		t.Fatalf("RST frame = %+v ok=%v, want CloseSeen", rec, ok)
	}
	if _, _, ok := ParseFrame([]byte{0x01, 0x02}); ok {
		t.Fatal("short frame accepted")
	}
}

func TestParseDNSQuestionAndResolverLine(t *testing.T) {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	msg = append(msg, 7)
	msg = append(msg, []byte("example")...)
	msg = append(msg, 3)
	msg = append(msg, []byte("com")...)
	msg = append(msg, 0, 0, 1, 0, 1)
	name, ok := ParseDNSQuestion(msg)
	if !ok || name != "example.com" {
		t.Fatalf("qname = %q ok=%v", name, ok)
	}
	ip, q, ok := ParseResolverLogLine("Dec 13 10:00:00 router dnsmasq[912]: query[AAAA] a.b.example from 192.168.1.10")
	if !ok || ip != "192.168.1.10" || q != "a.b.example" {
		t.Fatalf("resolver line = %q %q ok=%v", ip, q, ok)
	}
	if _, _, ok := ParseResolverLogLine("dnsmasq: forwarded example.com to 8.8.8.8"); ok {
		t.Fatal("non-query line accepted")
	}
}

func attrBytes(typ uint16, data []byte) []byte {
	length := 4 + len(data)
	out := make([]byte, (length+3)&^3)
	binary.LittleEndian.PutUint16(out[0:2], uint16(length))
	binary.LittleEndian.PutUint16(out[2:4], typ)
	copy(out[4:], data)
	return out
}

func nestedAttrBytes(typ uint16, data []byte) []byte {
	return attrBytes(typ|0x8000, data) // NLA_F_NESTED, as the kernel sends
}

func conntrackCounters(packets, bytes uint64) []byte {
	pk := make([]byte, 8)
	binary.BigEndian.PutUint64(pk, packets)
	by := make([]byte, 8)
	binary.BigEndian.PutUint64(by, bytes)
	return append(attrBytes(ctaCountersPackets, pk), attrBytes(ctaCountersBytes, by)...)
}

func conntrackProtoInfo(tcpState byte) []byte {
	return nestedAttrBytes(ctaProtoInfo, nestedAttrBytes(ctaProtoInfoTCP, attrBytes(ctaProtoInfoState, []byte{tcpState})))
}

func wrapConntrackMsg(family byte, kind int, body []byte) []byte {
	total := 16 + 4 + len(body)
	msg := make([]byte, total)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(total))
	binary.LittleEndian.PutUint16(msg[4:6], uint16(ctSubsystem<<8|kind))
	msg[16] = family
	copy(msg[20:], body)
	return msg
}

func buildConntrackMsg() []byte {
	var body []byte
	ipAttrs := append(attrBytes(ctaTupleIPSrc, []byte{10, 0, 0, 1}), attrBytes(ctaTupleIPDst, []byte{203, 0, 113, 7})...)
	protoAttrs := attrBytes(ctaTupleProtoNum, []byte{6})
	sp := make([]byte, 2)
	binary.BigEndian.PutUint16(sp, 51244)
	protoAttrs = append(protoAttrs, attrBytes(ctaTupleProtoSport, sp)...)
	dp := make([]byte, 2)
	binary.BigEndian.PutUint16(dp, 443)
	protoAttrs = append(protoAttrs, attrBytes(ctaTupleProtoDport, dp)...)
	tuple := append(attrBytes(ctaTupleIP, ipAttrs), nestedAttrBytes(ctaTupleProto, protoAttrs)...)
	body = append(body, nestedAttrBytes(ctaTupleOrig, tuple)...)
	st := make([]byte, 4)
	binary.BigEndian.PutUint32(st, ipsConfirmed|ipsSeenReply) // CTA_STATUS is network order
	body = append(body, attrBytes(ctaStatus, st)...)
	body = append(body, conntrackProtoInfo(tcpConntrackEstablished)...)
	body = append(body, nestedAttrBytes(ctaCountersOrig, conntrackCounters(12, 4096))...)
	body = append(body, nestedAttrBytes(ctaCountersReply, conntrackCounters(10, 2048))...)
	return wrapConntrackMsg(nfgenAFInet, ctMsgNew, body)
}

func TestParseConntrackMessage(t *testing.T) {
	rec, ok := ParseConntrackMessage(buildConntrackMsg())
	if !ok {
		t.Fatal("conntrack message rejected")
	}
	if rec.SrcIP != "10.0.0.1" || rec.DstIP != "203.0.113.7" || rec.SrcPort != 51244 ||
		rec.DstPort != 443 || rec.Packets != 22 || rec.Bytes != 6144 || rec.State != StateEstablished {
		t.Fatalf("record = %+v, want established with both legs summed", rec)
	}
	del := buildConntrackMsg()
	binary.LittleEndian.PutUint16(del[4:6], uint16(ctSubsystem<<8|ctMsgDelete))
	drec, ok := ParseConntrackMessage(del)
	if !ok || drec.State != StateClosed || !drec.CloseSeen || !drec.closeOnly {
		t.Fatalf("delete record = %+v ok=%v, want closed delete notification", drec, ok)
	}
	msgs := SplitNetlinkMessages(append(buildConntrackMsg(), buildConntrackMsg()...))
	if len(msgs) != 2 {
		t.Fatalf("split = %d messages, want 2", len(msgs))
	}
}

func TestParseConntrackIPv6Message(t *testing.T) {
	var body []byte
	src := make([]byte, 16)
	copy(src, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	dst := make([]byte, 16)
	copy(dst, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	ipAttrs := append(attrBytes(ctaTupleIPv6Src, src), attrBytes(ctaTupleIPv6Dst, dst)...)
	protoAttrs := attrBytes(ctaTupleProtoNum, []byte{6})
	sp := make([]byte, 2)
	binary.BigEndian.PutUint16(sp, 40000)
	protoAttrs = append(protoAttrs, attrBytes(ctaTupleProtoSport, sp)...)
	dp := make([]byte, 2)
	binary.BigEndian.PutUint16(dp, 443)
	protoAttrs = append(protoAttrs, attrBytes(ctaTupleProtoDport, dp)...)
	tuple := append(attrBytes(ctaTupleIP, ipAttrs), nestedAttrBytes(ctaTupleProto, protoAttrs)...)
	body = append(body, nestedAttrBytes(ctaTupleOrig, tuple)...)
	st := make([]byte, 4)
	binary.BigEndian.PutUint32(st, ipsConfirmed)
	body = append(body, attrBytes(ctaStatus, st)...)
	body = append(body, conntrackProtoInfo(tcpConntrackEstablished)...)
	body = append(body, nestedAttrBytes(ctaCountersOrig, conntrackCounters(3, 600))...)
	rec, ok := ParseConntrackMessage(wrapConntrackMsg(nfgenAFInet6, ctMsgNew, body))
	if !ok {
		t.Fatal("IPv6 conntrack message rejected")
	}
	if rec.SrcIP != "2001:db8::1" || rec.DstIP != "2001:db8::2" || rec.Packets != 3 || rec.Bytes != 600 {
		t.Fatalf("IPv6 record = %+v", rec)
	}
}

func TestParseTCPTable(t *testing.T) {
	buf := make([]byte, 4+48)
	binary.LittleEndian.PutUint32(buf[0:4], 2)
	row := buf[4:28]
	binary.LittleEndian.PutUint32(row[0:4], 5) // ESTABLISHED
	copy(row[4:8], []byte{192, 168, 1, 10})
	binary.BigEndian.PutUint16(row[8:10], 49152)
	copy(row[12:16], []byte{93, 184, 216, 34})
	binary.BigEndian.PutUint16(row[16:18], 443)
	binary.LittleEndian.PutUint32(row[20:24], 1234)
	binary.LittleEndian.PutUint32(buf[28:32], 2) // second row LISTEN -> skipped
	recs := ParseTCPTable(buf)
	if len(recs) != 1 {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[0]
	if r.SrcIP != "192.168.1.10" || r.SrcPort != 49152 || r.DstPort != 443 || r.OwnerPID != 1234 || r.State != StateEstablished || r.Direction != DirOutbound {
		t.Fatalf("record = %+v", r)
	}
}

func TestBadRecordsAreCountedNotEmitted(t *testing.T) {
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	tb.Observe(Record{Proto: "tcp"}, time.Unix(1700000000, 0))
	if len(emitted) != 0 || tb.Stats().BadRecord != 1 {
		t.Fatalf("emitted=%v stats=%+v, want counted bad record, nothing emitted", emitted, tb.Stats())
	}
}

var _ = fmt.Sprint

func TestParseTCP6Table(t *testing.T) {
	buf := make([]byte, 4+56)
	binary.LittleEndian.PutUint32(buf[0:4], 1)
	row := buf[4:60]
	copy(row[0:16], net.ParseIP("2001:db8::10").To16())
	binary.BigEndian.PutUint16(row[20:22], 49152)
	copy(row[24:40], net.ParseIP("2001:db8::20").To16())
	binary.BigEndian.PutUint16(row[44:46], 443)
	binary.LittleEndian.PutUint32(row[48:52], 5) // ESTABLISHED
	binary.LittleEndian.PutUint32(row[52:56], 4321)
	recs := ParseTCP6Table(buf)
	if len(recs) != 1 {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[0]
	if r.SrcIP != "2001:db8::10" || r.SrcPort != 49152 || r.DstIP != "2001:db8::20" || r.DstPort != 443 ||
		r.OwnerPID != 4321 || r.State != StateEstablished || r.Direction != DirOutbound {
		t.Fatalf("record = %+v", r)
	}
}
