package flow

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func closeFlow(t *testing.T, tb *Table, emitted *[]Record, rec Record, now time.Time) Record {
	t.Helper()
	before := len(*emitted)
	rec.CloseSeen = true
	tb.Observe(rec, now)
	if len(*emitted) != before+1 {
		t.Fatalf("close emitted %d records, want 1 (before=%d)", len(*emitted)-before, before)
	}
	return (*emitted)[len(*emitted)-1]
}

func TestDirectionClassificationWithLocalIPs(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	cases := []struct {
		name    string
		local   []string
		transit bool
		src     string
		dst     string
		want    string
	}{
		{"outbound", []string{"10.0.0.5"}, false, "10.0.0.5", "203.0.113.10", DirOutbound},
		{"inbound", []string{"10.0.0.5"}, false, "203.0.113.10", "10.0.0.5", DirInbound},
		{"unknown without local set", nil, false, "10.0.0.5", "203.0.113.10", DirUnknown},
		{"unknown between two local", []string{"10.0.0.5", "10.0.0.6"}, false, "10.0.0.5", "10.0.0.6", DirUnknown},
		{"transit disabled", []string{"10.0.0.5"}, false, "198.51.100.1", "203.0.113.10", DirUnknown},
		{"transit router", []string{"10.0.0.5"}, true, "198.51.100.1", "203.0.113.10", DirTransit},
		{"loopback", []string{"127.0.0.1"}, true, "127.0.0.1", "127.0.0.1", DirUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got Record
			tb := NewTable(4, func(r Record) { got = r })
			tb.SetLocalIPs(tc.local)
			tb.SetTransitEnabled(tc.transit)
			rec := recTuple("tcp", tc.src, 4000, tc.dst, 443)
			rec.CloseSeen = true
			tb.Observe(rec, t0)
			if got.Direction != tc.want {
				t.Fatalf("direction = %q, want %q (record %+v)", got.Direction, tc.want, got)
			}
		})
	}
	// A source that already knows direction (Windows table orientation)
	// keeps it even if the local IP set would imply the opposite.
	var got Record
	tb := NewTable(4, func(r Record) { got = r })
	tb.SetLocalIPs([]string{"10.0.0.5"})
	rec := recTuple("tcp", "10.0.0.5", 4000, "203.0.113.10", 443)
	rec.Direction = DirInbound
	rec.CloseSeen = true
	tb.Observe(rec, t0)
	if got.Direction != DirInbound {
		t.Fatalf("explicit direction overwritten: %q", got.Direction)
	}
}

func TestTCPFINSemantics(t *testing.T) {
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	fwd := Record{Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 40000, DstIP: "10.0.0.2", DstPort: 443,
		Sensor: SensorAFPacket, Incremental: true}
	rev := Record{Proto: "tcp", SrcIP: "10.0.0.2", SrcPort: 443, DstIP: "10.0.0.1", DstPort: 40000,
		Sensor: SensorAFPacket, Incremental: true}

	syn := fwd
	syn.State, syn.Bytes, syn.Packets, syn.SynSeen = StateNew, 60, 1, true
	tb.Observe(syn, t0)
	synack := rev
	synack.State, synack.Bytes, synack.Packets, synack.SynSeen = StateEstablished, 60, 1, true
	tb.Observe(synack, t0.Add(time.Second))
	finFwd := fwd
	finFwd.State, finFwd.Bytes, finFwd.Packets, finFwd.FinSeen = StateEstablished, 40, 1, true
	tb.Observe(finFwd, t0.Add(2*time.Second))
	if len(emitted) != 0 {
		t.Fatalf("single FIN closed the flow: %+v", emitted)
	}
	finRev := rev
	finRev.State, finRev.Bytes, finRev.Packets, finRev.FinSeen = StateEstablished, 40, 1, true
	tb.Observe(finRev, t0.Add(3*time.Second))
	if len(emitted) != 1 || emitted[0].State != StateClosed {
		t.Fatalf("FIN both ways = %+v, want one closed", emitted)
	}
	if emitted[0].Bytes != 200 || emitted[0].Packets != 4 || emitted[0].SrcPort != 40000 {
		t.Fatalf("closed record counters/orientation wrong: %+v", emitted[0])
	}
	if tb.Stats().Active != 0 {
		t.Fatalf("active after close = %d, want 0", tb.Stats().Active)
	}
	// The final ACK after both FINs must not create a phantom flow.
	finalACK := fwd
	finalACK.State, finalACK.Bytes, finalACK.Packets = StateEstablished, 40, 1
	tb.Observe(finalACK, t0.Add(3100*time.Millisecond))
	if len(emitted) != 1 || tb.Stats().Active != 0 {
		t.Fatalf("post-close ACK created a flow: active=%d emitted=%d", tb.Stats().Active, len(emitted))
	}
	// A fresh SYN within the suppression window is a new flow.
	newSYN := syn
	tb.Observe(newSYN, t0.Add(4*time.Second))
	if tb.Stats().Active != 1 {
		t.Fatalf("fresh SYN suppressed: active=%d", tb.Stats().Active)
	}

	// RST in either direction closes immediately.
	emitted = nil
	tb2 := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	live := fwd
	live.State, live.Bytes, live.Packets = StateEstablished, 100, 2
	tb2.Observe(live, t0)
	rst := rev
	rst.State, rst.Bytes, rst.Packets, rst.CloseSeen = StateEstablished, 40, 1, true
	tb2.Observe(rst, t0.Add(time.Second))
	if len(emitted) != 1 || emitted[0].State != StateClosed || emitted[0].SrcPort != 40000 {
		t.Fatalf("RST close = %+v", emitted)
	}
}

func TestSamplingMetadataAndFactor(t *testing.T) {
	var emitted []Record
	tb := NewTable(100, func(r Record) { emitted = append(emitted, r) })
	tb.SetSampler(NewSampler(2))
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < 10; i++ {
		tb.Observe(recTuple("tcp", "10.0.0.1", 10000+i, "10.0.0.2", 443), t0)
	}
	st := tb.Stats()
	if st.SampleFactor < 2 {
		t.Fatalf("sample factor = %d, want >= 2 above ceiling", st.SampleFactor)
	}
	if st.Sampled == 0 {
		t.Fatal("sampled counter stayed zero above ceiling")
	}
	tb.mu.Lock()
	whole, sampled := 0, 0
	for _, ent := range tb.entries {
		if ent.rec.Sampling == "" {
			whole++
			continue
		}
		sampled++
		if !strings.HasPrefix(ent.rec.Sampling, "sampled:1-in-") {
			t.Fatalf("unexpected sampling label %q", ent.rec.Sampling)
		}
	}
	tb.mu.Unlock()
	if whole == 0 || sampled == 0 {
		t.Fatalf("admitted flows whole=%d sampled=%d, want both", whole, sampled)
	}
	ev := Record{Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 1, DstIP: "10.0.0.2", DstPort: 443,
		Sampling: "sampled:1-in-4", firstSeenAt: t0}.ToEvent("a1", "host", "linux", "dev", t0)
	if ev.Sampling != "sampled:1-in-4" {
		t.Fatalf("event sampling = %q", ev.Sampling)
	}
	tbNoSampler := NewTable(4, func(Record) {})
	if got := tbNoSampler.Stats().SampleFactor; got != 1 {
		t.Fatalf("no-sampler factor = %d, want 1", got)
	}
}

// TestSampledLabelOnlyForActuallySampledAdmissions locks the metadata rule:
// flows admitted inside the ceiling stay unlabeled even when the sampler's
// factor is still elevated from a previous overload window. Labeling them
// would misreport whole flows as sampled:1-in-N and allocate a string for
// every new flow at the nominal ceiling.
func TestSampledLabelOnlyForActuallySampledAdmissions(t *testing.T) {
	var emitted []Record
	tb := NewTable(100, func(r Record) { emitted = append(emitted, r) })
	tb.SetSampler(NewSampler(3))
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < 12; i++ {
		tb.Observe(recTuple("tcp", "10.0.0.1", 20000+i, "10.0.0.2", 443), t0)
	}
	if st := tb.Stats(); st.SampleFactor < 2 {
		t.Fatalf("factor = %d after overload window, want >= 2", st.SampleFactor)
	}
	t1 := t0.Add(time.Second)
	for i := 0; i < 3; i++ {
		rec := recTuple("tcp", "10.0.0.1", 30000+i, "10.0.0.2", 443)
		tb.Observe(rec, t1)
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	for _, port := range []int{30000, 30001, 30002} {
		ent, ok := tb.entries[flowPairKey(recTuple("tcp", "10.0.0.1", port, "10.0.0.2", 443))]
		if !ok {
			t.Fatalf("within-ceiling flow port %d missing", port)
		}
		if ent.rec.Sampling != "" {
			t.Fatalf("within-ceiling flow port %d mislabeled %q", port, ent.rec.Sampling)
		}
	}
}

// TestFastIPHelpersMatchReference locks parseIPv4Fast, validIP,
// isLoopbackIP and the ipCache interner to their standard-library reference
// behavior so the hot-path shortcuts cannot widen validation or loopback
// detection.
func TestFastIPHelpersMatchReference(t *testing.T) {
	cases := []string{
		"0.0.0.0", "127.0.0.1", "127.255.255.255", "10.0.0.1", "255.255.255.255",
		"01.2.3.4", "1.02.3.4", "1.2.3.04", "1.2.3", "1.2.3.4.5", "256.1.1.1",
		"1.2.3.", ".1.2.3", "1..2.3", " 127.0.0.1", "127.0.0.1 ", "127.0.0.1%lo",
		"::1", "::", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "2001:db8::1", "fe80::1%eth0",
		"", "not-an-ip",
	}
	for _, s := range cases {
		addr, err := netip.ParseAddr(s)
		wantValid := err == nil && addr.Zone() == ""
		if got := validIP(s); got != wantValid {
			t.Errorf("validIP(%q) = %v, want %v", s, got, wantValid)
		}
		ip := net.ParseIP(canonicalIP(s))
		wantLoop := ip != nil && ip.IsLoopback()
		if got := isLoopbackIP(s); got != wantLoop {
			t.Errorf("isLoopbackIP(%q) = %v, want %v", s, got, wantLoop)
		}
		if v4, ok := parseIPv4Fast(s); ok {
			want := netip.AddrFrom4([4]byte{byte(v4 >> 24), byte(v4 >> 16), byte(v4 >> 8), byte(v4)})
			if want.String() != s {
				t.Errorf("parseIPv4Fast(%q) decoded to %s", s, want.String())
			}
		}
	}
	var cache ipCache
	for i := 0; i < 600; i++ {
		b := []byte{byte(i), byte(i >> 8), byte(i * 3), 255 - byte(i)}
		want := dotted4(b)
		for pass := 0; pass < 2; pass++ {
			if got := cache.dotted4(b); got != want {
				t.Fatalf("cache.dotted4(%v) pass %d = %q, want %q", b, pass, got, want)
			}
		}
		var b6 [16]byte
		for j := range b6 {
			b6[j] = byte(i + j)
		}
		want6 := net.IP(b6[:]).String()
		for pass := 0; pass < 2; pass++ {
			if got := cache.ipv6String(b6[:]); got != want6 {
				t.Fatalf("cache.ipv6String pass %d = %q, want %q", pass, got, want6)
			}
		}
	}
}

func TestDNSCorrelationStrictClientAndNonDNSFlow(t *testing.T) {
	var emitted []Record
	tb := NewTable(16, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"10.0.0.5"})
	t0 := time.Unix(1700000000, 0)
	tb.ObserveDNS("10.0.0.5", "example.com", t0)

	query := recTuple("udp", "10.0.0.5", 53000, "8.8.8.8", 53)
	if got := closeFlow(t, tb, &emitted, query, t0); got.DNSQname != "" || got.Direction != DirOutbound {
		t.Fatalf("DNS query flow consumed its own qname: dir=%q qname=%q", got.Direction, got.DNSQname)
	}

	tb.ObserveDNS("203.0.113.9", "remote.example", t0)
	inbound := recTuple("tcp", "203.0.113.9", 50000, "10.0.0.5", 443)
	if got := closeFlow(t, tb, &emitted, inbound, t0.Add(time.Second)); got.DNSQname != "" || got.Direction != DirInbound {
		t.Fatalf("inbound flow consumed a qname: dir=%q qname=%q", got.Direction, got.DNSQname)
	}

	outbound := recTuple("tcp", "10.0.0.5", 52000, "93.184.216.34", 443)
	if got := closeFlow(t, tb, &emitted, outbound, t0.Add(2*time.Second)); got.DNSQname != "example.com" {
		t.Fatalf("next outbound flow qname = %q, want example.com", got.DNSQname)
	}
	second := recTuple("tcp", "10.0.0.5", 52001, "93.184.216.34", 443)
	if got := closeFlow(t, tb, &emitted, second, t0.Add(3*time.Second)); got.DNSQname != "" {
		t.Fatalf("qname consumed twice: %q", got.DNSQname)
	}
	tb.Tick(t0.Add(121 * time.Second))
	if got := tb.Stats().DNSOrphan; got != 1 {
		t.Fatalf("DNS orphans = %d, want 1", got)
	}
}

func TestDNSConcurrentQueriesAreNotMisattributed(t *testing.T) {
	var emitted []Record
	tb := NewTable(16, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"10.0.0.5"})
	t0 := time.Unix(1700000000, 0)
	tb.ObserveDNS("10.0.0.5", "first.example", t0)
	tb.ObserveDNS("10.0.0.5", "second.example", t0.Add(100*time.Millisecond))
	flow := recTuple("tcp", "10.0.0.5", 52000, "93.184.216.34", 443)
	if got := closeFlow(t, tb, &emitted, flow, t0.Add(time.Second)); got.DNSQname != "" {
		t.Fatalf("concurrent DNS queries misattributed qname %q", got.DNSQname)
	}
	st := tb.Stats()
	if st.DNSAmbiguous != 2 || st.DNSCorrelated != 0 {
		t.Fatalf("dns stats ambiguous=%d correlated=%d, want 2/0", st.DNSAmbiguous, st.DNSCorrelated)
	}
	// A single pending query is still correlated and counted.
	tb.ObserveDNS("10.0.0.5", "single.example", t0.Add(2*time.Second))
	next := recTuple("tcp", "10.0.0.5", 52001, "93.184.216.34", 443)
	if got := closeFlow(t, tb, &emitted, next, t0.Add(3*time.Second)); got.DNSQname != "single.example" {
		t.Fatalf("single query qname = %q, want single.example", got.DNSQname)
	}
	if got := tb.Stats().DNSCorrelated; got != 1 {
		t.Fatalf("dns correlated = %d, want 1", got)
	}
}

func TestDNSQnameCapsAreCounted(t *testing.T) {
	var emitted []Record
	tb := NewTable(16, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < 200; i++ {
		tb.ObserveDNS("10.0.0.5", "q.example", t0)
	}
	if st := tb.Stats(); st.DNSSampled == 0 {
		t.Fatal("50 qnames/s ceiling did not count sampled names")
	}
	tb.mu.Lock()
	total := 0
	for _, list := range tb.dnsPend {
		total += len(list)
	}
	tb.mu.Unlock()
	if total >= 200 {
		t.Fatalf("rate ceiling did not bound pending names: %d", total)
	}

	tb2 := NewTable(16, func(r Record) { emitted = append(emitted, r) })
	tb2.mu.Lock()
	tb2.dnsCap = 3
	tb2.mu.Unlock()
	for i := 0; i < 10; i++ {
		tb2.ObserveDNS("10.0.0.5", "q.example", t0)
	}
	if got := tb2.Stats().DNSSampled; got != 7 {
		t.Fatalf("pending cap sampled = %d, want 7", got)
	}
}

func TestEventTimestampUsesEmissionTime(t *testing.T) {
	var emitted []Record
	tb := NewTable(8, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	rec := recTuple("tcp", "10.0.0.1", 4000, "10.0.0.2", 443)
	tb.Observe(rec, t0)
	closeRec := rec
	closeRec.CloseSeen = true
	tb.Observe(closeRec, t0.Add(5*time.Second))
	if len(emitted) != 1 {
		t.Fatalf("emitted = %d, want 1", len(emitted))
	}
	ev := emitted[0].ToEvent("a1", "host", "linux", "dev", time.Now())
	if !ev.Timestamp.Equal(t0.Add(5 * time.Second)) {
		t.Fatalf("timestamp = %v, want close time %v", ev.Timestamp, t0.Add(5*time.Second))
	}
	if ev.FlowID != FlowID(emitted[0], t0) {
		t.Fatalf("flow id did not keep start time: %s vs %s", ev.FlowID, FlowID(emitted[0], t0))
	}

	// Periodic updates also stamp their emission time, not the start.
	emitted = nil
	tb2 := NewTable(8, func(r Record) { emitted = append(emitted, r) })
	tb2.Observe(rec, t0)
	upd := rec
	upd.Bytes, upd.Packets = 900, 4
	tb2.Observe(upd, t0.Add(250*time.Second))
	tb2.Tick(t0.Add(PeriodicInterval + time.Second))
	if len(emitted) != 1 || emitted[0].State != StateEstablished {
		t.Fatalf("periodic update = %+v", emitted)
	}
	pev := emitted[0].ToEvent("a1", "host", "linux", "dev", time.Now())
	if !pev.Timestamp.Equal(t0.Add(PeriodicInterval + time.Second)) {
		t.Fatalf("periodic timestamp = %v, want %v", pev.Timestamp, t0.Add(PeriodicInterval+time.Second))
	}
}

func TestProcNetOrientsListenerRowsAndSkipsDeadStates(t *testing.T) {
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	content := header +
		"   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 00000000 100 0 0 10 0\n" +
		"   1: 0A00000A:0050 057100CB:C350 01 00000000:00000000 00:00000000 00000000     0        0 2 1 00000000 100 0 0 10 0\n" +
		"   2: 0A00000A:9C41 057100CB:01BB 06 00000000:00000000 00:00000000 00000000     0        0 3 1 00000000 100 0 0 10 0\n" +
		"   3: 0A00000A:9C42 057100CB:01BB 01 00000000:00000000 00:00000000 00000000     0        0 4 1 00000000 100 0 0 10 0\n"
	recs := ParseProcNet(content, "tcp")
	if len(recs) != 2 {
		t.Fatalf("records = %+v, want inbound accepted + outbound, TIME_WAIT skipped", recs)
	}
	in := recs[0]
	if in.SrcIP != "203.0.113.5" || in.SrcPort != 50000 || in.DstIP != "10.0.0.10" || in.DstPort != 80 {
		t.Fatalf("accepted row orientation = %+v, want remote -> local", in)
	}
	if in.Direction != DirInbound || in.State != StateEstablished || in.Bytes != 0 || in.Packets != 0 {
		t.Fatalf("accepted row = %+v", in)
	}
	out := recs[1]
	if out.SrcIP != "10.0.0.10" || out.SrcPort != 40002 || out.DstIP != "203.0.113.5" || out.DstPort != 443 ||
		out.Direction != DirOutbound {
		t.Fatalf("outbound row = %+v", out)
	}
}

func TestParseProcNetIPv6(t *testing.T) {
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	content := header +
		"   0: B80D0120000000000000000001000000:C350 00470626000000000000000002000000:01BB 01 00000000:00000000 00:00000000 00000000     0        0 5 1 00000000 100 0 0 10 0\n"
	recs := ParseProcNet(content, "tcp")
	if len(recs) != 1 {
		t.Fatalf("IPv6 records = %+v", recs)
	}
	r := recs[0]
	if r.SrcIP != "2001:db8::1" || r.DstIP != "2606:4700::2" || r.SrcPort != 50000 || r.DstPort != 443 ||
		r.Direction != DirOutbound || r.State != StateEstablished {
		t.Fatalf("IPv6 record = %+v", r)
	}
}

func TestParseNfConntrackSkipsDeadStates(t *testing.T) {
	content := "tcp 6 120 TIME_WAIT src=10.0.0.5 dst=203.0.113.10 sport=51244 dport=443 packets=1 bytes=60 src=203.0.113.10 dst=10.0.0.5 sport=443 dport=51244 packets=1 bytes=60 [ASSURED]\n" +
		"icmp 1 29 src=10.0.0.5 dst=8.8.8.8 type=8 code=0 id=1 packets=1 bytes=84 src=8.8.8.8 dst=10.0.0.5 type=0 code=0 id=1 packets=1 bytes=84 mark=0 use=1\n"
	recs := ParseNfConntrack(content)
	if len(recs) != 1 || recs[0].Proto != "icmp" || recs[0].Packets != 2 || recs[0].Bytes != 168 {
		t.Fatalf("records = %+v, want TIME_WAIT skipped and ICMP legs summed", recs)
	}
}

func tcpRowBytes(state uint32, local []byte, localPort uint16, remote []byte, remotePort uint16, pid uint32) []byte {
	row := make([]byte, 24)
	binary.LittleEndian.PutUint32(row[0:4], state)
	copy(row[4:8], local)
	binary.BigEndian.PutUint16(row[8:10], localPort)
	copy(row[12:16], remote)
	binary.BigEndian.PutUint16(row[16:18], remotePort)
	binary.LittleEndian.PutUint32(row[20:24], pid)
	return row
}

func tcpTableBytes(rows ...[]byte) []byte {
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(rows)))
	for _, row := range rows {
		buf = append(buf, row...)
	}
	return buf
}

func TestTCPTableOrientationAndDeadStates(t *testing.T) {
	any4 := []byte{0, 0, 0, 0}
	lan := []byte{192, 168, 1, 10}
	remote := []byte{203, 0, 113, 5}
	cdn := []byte{93, 184, 216, 34}
	lo := []byte{127, 0, 0, 1}
	buf := tcpTableBytes(
		tcpRowBytes(2, any4, 80, any4, 0, 10),       // LISTEN
		tcpRowBytes(5, lan, 80, remote, 50000, 111), // accepted inbound
		tcpRowBytes(5, lan, 50000, cdn, 443, 222),   // outbound
		tcpRowBytes(11, lan, 50001, cdn, 443, 0),    // TIME_WAIT
		tcpRowBytes(1, lan, 50002, cdn, 443, 0),     // CLOSED
		tcpRowBytes(2, lo, 8080, any4, 0, 10),       // loopback listener
		tcpRowBytes(5, lo, 8080, lo, 50001, 333),    // loopback accepted
		tcpRowBytes(5, lo, 50001, lo, 8080, 444),    // loopback client
	)
	recs := ParseTCPTable(buf)
	if len(recs) != 4 {
		t.Fatalf("records = %+v, want 4 (dead states skipped)", recs)
	}
	in := recs[0]
	if in.SrcIP != "203.0.113.5" || in.SrcPort != 50000 || in.DstIP != "192.168.1.10" || in.DstPort != 80 ||
		in.Direction != DirInbound || in.OwnerPID != 111 || in.Bytes != 0 || in.Packets != 0 {
		t.Fatalf("accepted row = %+v", in)
	}
	out := recs[1]
	if out.SrcIP != "192.168.1.10" || out.SrcPort != 50000 || out.DstIP != "93.184.216.34" || out.DstPort != 443 ||
		out.Direction != DirOutbound || out.OwnerPID != 222 {
		t.Fatalf("outbound row = %+v", out)
	}
	for _, loop := range recs[2:] {
		if loop.SrcIP != "127.0.0.1" || loop.SrcPort != 50001 || loop.DstIP != "127.0.0.1" || loop.DstPort != 8080 ||
			loop.Direction != DirUnknown {
			t.Fatalf("loopback row = %+v", loop)
		}
	}
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	tb.ObserveSnapshot(recs, t0, 5*time.Second)
	if tb.Stats().Active != 3 {
		t.Fatalf("loopback pair did not merge: active=%d", tb.Stats().Active)
	}
	tb.Tick(t0.Add(301 * time.Second))
	for _, ev := range emitted {
		if ev.State != StateClosed && ev.State != StateExpired {
			t.Fatalf("unexpected periodic event: %+v", ev)
		}
	}
}

func TestConntrackStatusAndTCPStateMapping(t *testing.T) {
	base := func(proto byte, sport, dport uint16, status uint32, withProtoInfo bool, tcpState byte) []byte {
		var body []byte
		ipAttrs := append(attrBytes(ctaTupleIPSrc, []byte{10, 0, 0, 1}), attrBytes(ctaTupleIPDst, []byte{203, 0, 113, 7})...)
		protoAttrs := attrBytes(ctaTupleProtoNum, []byte{proto})
		sp := make([]byte, 2)
		binary.BigEndian.PutUint16(sp, sport)
		protoAttrs = append(protoAttrs, attrBytes(ctaTupleProtoSport, sp)...)
		dp := make([]byte, 2)
		binary.BigEndian.PutUint16(dp, dport)
		protoAttrs = append(protoAttrs, attrBytes(ctaTupleProtoDport, dp)...)
		tuple := append(attrBytes(ctaTupleIP, ipAttrs), nestedAttrBytes(ctaTupleProto, protoAttrs)...)
		body = append(body, nestedAttrBytes(ctaTupleOrig, tuple)...)
		st := make([]byte, 4)
		binary.BigEndian.PutUint32(st, status)
		body = append(body, attrBytes(ctaStatus, st)...)
		if withProtoInfo {
			body = append(body, conntrackProtoInfo(tcpState)...)
		}
		return wrapConntrackMsg(nfgenAFInet, ctMsgNew, body)
	}
	cases := []struct {
		name          string
		msg           []byte
		wantState     string
		wantClosing   bool
		wantCloseOnly bool
		wantSyn       bool
	}{
		{"confirmed but no reply is new", base(6, 4000, 443, ipsConfirmed, false, 0), StateNew, false, false, false},
		{"seen reply is established", base(6, 4000, 443, ipsConfirmed|ipsSeenReply, false, 0), StateEstablished, false, false, false},
		{"tcp syn_sent is new", base(6, 4000, 443, ipsConfirmed, true, tcpConntrackSynSent), StateNew, false, false, true},
		{"tcp syn_recv is new", base(6, 4000, 443, ipsConfirmed, true, tcpConntrackSynRecv), StateNew, false, false, true},
		{"tcp established", base(6, 4000, 443, ipsConfirmed, true, tcpConntrackEstablished), StateEstablished, false, false, false},
		{"tcp fin_wait half-close stays established", base(6, 4000, 443, ipsConfirmed, true, tcpConntrackFinWait), StateEstablished, false, false, false},
		{"tcp time_wait closes", base(6, 4000, 443, ipsConfirmed, true, tcpConntrackTimeWait), StateClosed, true, true, false},
		{"tcp close rst closes", base(6, 4000, 443, ipsConfirmed, true, tcpConntrackClose), StateClosed, true, true, false},
		{"udp one-way confirmed is new", base(17, 4000, 53, ipsConfirmed, false, 0), StateNew, false, false, false},
		{"udp reply is established", base(17, 4000, 53, ipsConfirmed|ipsSeenReply, false, 0), StateEstablished, false, false, false},
	}
	for _, tc := range cases {
		rec, ok := ParseConntrackMessage(tc.msg)
		if !ok || rec.State != tc.wantState || rec.CloseSeen != tc.wantClosing || rec.closeOnly != tc.wantCloseOnly || rec.SynSeen != tc.wantSyn {
			t.Errorf("%s: rec=%+v ok=%v, want state=%s closing=%v closeOnly=%v syn=%v", tc.name, rec, ok, tc.wantState, tc.wantClosing, tc.wantCloseOnly, tc.wantSyn)
		}
	}
}

func TestParseConntrackMessageRejectsMalformedAndOverflowing(t *testing.T) {
	withExtra := func(extra []byte) []byte {
		full := buildConntrackMsg()
		body := append([]byte(nil), full[20:]...)
		return wrapConntrackMsg(nfgenAFInet, ctMsgNew, append(body, extra...))
	}
	cases := []struct {
		name string
		msg  []byte
	}{
		{"truncated attr header", wrapConntrackMsg(nfgenAFInet, ctMsgNew, []byte{4, 0})},
		{"unaligned trailing bytes", wrapConntrackMsg(nfgenAFInet, ctMsgNew, []byte{4, 0, 1, 0, 0xff})},
		{"truncated counter data", withExtra(nestedAttrBytes(ctaCountersOrig, attrBytes(ctaCountersPackets, []byte{0, 0, 0, 0})))},
		{"malformed nested counter attr", withExtra(nestedAttrBytes(ctaCountersOrig, []byte{2, 0, 1, 0}))},
		{"overflowing counter", withExtra(nestedAttrBytes(ctaCountersOrig, conntrackCounters(math.MaxUint64, 0)))},
		{"combined leg overflow", withExtra(nestedAttrBytes(ctaCountersReply, conntrackCounters(math.MaxInt64, math.MaxInt64)))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if rec, ok := ParseConntrackMessage(tc.msg); ok {
				t.Fatalf("malformed message accepted as %+v", rec)
			}
		})
	}
	if _, ok := ParseConntrackMessage(buildConntrackMsg()); !ok {
		t.Fatal("baseline message rejected")
	}
}

func TestDestroyAfterTimeWaitCloseDoesNotDuplicate(t *testing.T) {
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	live := recTuple("tcp", "10.0.0.1", 4000, "10.0.0.2", 443)
	live.Sensor = SensorConntrack
	live.Bytes, live.Packets = 900, 4
	tb.Observe(live, t0)
	timeWait := live
	timeWait.State, timeWait.CloseSeen, timeWait.Bytes, timeWait.Packets = StateClosed, true, 0, 0
	tb.Observe(timeWait, t0.Add(time.Second))
	if len(emitted) != 1 || emitted[0].State != StateClosed || emitted[0].Bytes != 900 {
		t.Fatalf("TIME_WAIT close = %+v, want closed with preserved counters", emitted)
	}
	destroy := timeWait
	destroy.closeOnly = true
	tb.Observe(destroy, t0.Add(122*time.Second))
	if len(emitted) != 1 {
		t.Fatalf("late destroy emitted duplicate: %+v", emitted)
	}
	// A TIME_WAIT/CLOSE row from a startup dump with no prior entry is
	// ignored instead of emitted as a zero-counter closed flow.
	var emitted2 []Record
	tb2 := NewTable(10, func(r Record) { emitted2 = append(emitted2, r) })
	timeWait.closeOnly = true
	tb2.Observe(timeWait, t0)
	if len(emitted2) != 0 || tb2.Stats().Active != 0 {
		t.Fatalf("closed dump row created a flow: emitted=%+v active=%d", emitted2, tb2.Stats().Active)
	}
}

func TestEventJSONHonestAbsences(t *testing.T) {
	ts := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	conntrack := Record{
		Proto: "tcp", SrcIP: "10.0.0.5", SrcPort: 51244, DstIP: "203.0.113.10", DstPort: 443,
		Direction: DirOutbound, State: StateClosed, Bytes: 4096, Packets: 12,
		DNSQname: "example.com", Sensor: SensorConntrack, firstSeenAt: ts.Add(-2 * time.Second), seenAt: ts,
	}
	raw, err := json.Marshal(conntrack.ToEvent("a1", "host", "linux", "2.0.0", ts))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"flow_bytes":4096`) || !strings.Contains(string(raw), `"flow_packets":12`) {
		t.Fatalf("conntrack counters missing: %s", raw)
	}
	if strings.Contains(string(raw), "owner_process") || strings.Contains(string(raw), `"pid"`) {
		t.Fatalf("conntrack invented owner fields: %s", raw)
	}
	t.Logf("conntrack: %s", raw)

	proc := Record{
		Proto: "tcp", SrcIP: "127.0.0.1", SrcPort: 50001, DstIP: "127.0.0.1", DstPort: 8080,
		Direction: DirUnknown, State: StateClosed, Sensor: SensorProc, firstSeenAt: ts.Add(-time.Second), seenAt: ts,
	}
	raw, err = json.Marshal(proc.ToEvent("a1", "host", "linux", "2.0.0", ts))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "flow_bytes") || strings.Contains(string(raw), "flow_packets") {
		t.Fatalf("unknown proc counters serialized as a value: %s", raw)
	}
	if strings.Contains(string(raw), "owner_process") || strings.Contains(string(raw), `"pid"`) {
		t.Fatalf("proc invented owner fields: %s", raw)
	}
	t.Logf("proc-no-counters: %s", raw)

	win := Record{
		Proto: "tcp", SrcIP: "192.168.1.10", SrcPort: 50000, DstIP: "93.184.216.34", DstPort: 443,
		Direction: DirOutbound, State: StateClosed, OwnerPID: 4321, OwnerProcess: "chrome.exe",
		Sensor: SensorProc, firstSeenAt: ts.Add(-time.Second), seenAt: ts,
	}
	raw, err = json.Marshal(win.ToEvent("a2", "winhost", "windows", "2.0.0", ts))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"owner_process":"chrome.exe"`) || !strings.Contains(string(raw), `"pid":4321`) {
		t.Fatalf("windows owner fields missing: %s", raw)
	}
	if strings.Contains(string(raw), "flow_bytes") {
		t.Fatalf("windows table invented counters: %s", raw)
	}
	t.Logf("windows-owner-no-counters: %s", raw)
}

func TestEnrichMatchesSourceOrDestination(t *testing.T) {
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	tb.SetLocalIPs([]string{"192.168.1.10"})
	in := recTuple("tcp", "203.0.113.5", 50000, "192.168.1.10", 443)
	tb.Observe(in, t0)
	if got := tb.EnrichByDst("203.0.113.5", 50000, 777, "server.exe"); got != 1 {
		t.Fatalf("enriched entries = %d, want 1", got)
	}
	found := false
	for _, ent := range tb.entries {
		if ent.rec.OwnerPID == 777 && ent.rec.OwnerProcess == "server.exe" {
			found = true
		}
	}
	if !found {
		t.Fatal("inbound entry with matching remote source was not enriched")
	}
}

func TestParseDNSQuestionRejectsHostileNamesAndResponses(t *testing.T) {
	header := func(flags uint16) []byte {
		h := make([]byte, 12)
		binary.BigEndian.PutUint16(h[2:4], flags)
		binary.BigEndian.PutUint16(h[4:6], 1)
		return h
	}
	appendQuestion := func(msg []byte, labels ...[]byte) []byte {
		for _, label := range labels {
			msg = append(msg, byte(len(label)))
			msg = append(msg, label...)
		}
		msg = append(msg, 0, 0, 1, 0, 1)
		return msg
	}
	badResponse := appendQuestion(header(0x8100), []byte("example"), []byte("com"))
	if _, ok := ParseDNSQuestion(badResponse); ok {
		t.Fatal("DNS response accepted as a question")
	}
	badOpcode := appendQuestion(header(0x0800), []byte("example"), []byte("com"))
	if _, ok := ParseDNSQuestion(badOpcode); ok {
		t.Fatal("non-standard opcode accepted")
	}
	overlong := appendQuestion(header(0x0100),
		[]byte(strings.Repeat("a", 63)), []byte(strings.Repeat("b", 63)),
		[]byte(strings.Repeat("c", 63)), []byte(strings.Repeat("d", 63)))
	if _, ok := ParseDNSQuestion(overlong); ok {
		t.Fatal("name over 255 wire bytes accepted")
	}
	maxName := appendQuestion(header(0x0100),
		[]byte(strings.Repeat("a", 63)), []byte(strings.Repeat("b", 63)),
		[]byte(strings.Repeat("c", 63)), []byte(strings.Repeat("d", 61)))
	name, ok := ParseDNSQuestion(maxName)
	if !ok || len(name) != maxDNSQnameLen {
		t.Fatalf("max-length name len=%d ok=%v, want %d", len(name), ok, maxDNSQnameLen)
	}
	badLabel := appendQuestion(header(0x0100), []byte("bad.label"), []byte("com"))
	if _, ok := ParseDNSQuestion(badLabel); ok {
		t.Fatal("label containing a dot accepted")
	}
	badControl := appendQuestion(header(0x0100), []byte("bad\x01label"), []byte("com"))
	if _, ok := ParseDNSQuestion(badControl); ok {
		t.Fatal("label containing a control byte accepted")
	}
	badUTF8 := appendQuestion(header(0x0100), []byte{0xff, 0xfe}, []byte("com"))
	if _, ok := ParseDNSQuestion(badUTF8); ok {
		t.Fatal("non-UTF-8 label accepted")
	}
	loop := header(0x0100)
	loop = append(loop, 0xC0, 0x0C)
	if _, ok := ParseDNSQuestion(loop); ok {
		t.Fatal("compression pointer loop accepted")
	}
	truncated := appendQuestion(header(0x0100), []byte("example"))
	truncated = truncated[:len(truncated)-2]
	if _, ok := ParseDNSQuestion(truncated); ok {
		t.Fatal("truncated qtype/qclass accepted")
	}

	if _, _, ok := ParseResolverLogLine("dnsmasq[1]: query[A] example.com from not-an-ip"); ok {
		t.Fatal("resolver line with invalid client IP accepted")
	}
	shortLabel := "dnsmasq[1]: query[A] " + strings.Repeat("a", 64) + ".com from 192.168.1.10"
	if _, _, ok := ParseResolverLogLine(shortLabel); ok {
		t.Fatal("resolver qname with label over 63 bytes accepted")
	}
	longName := "dnsmasq[1]: query[A] " + strings.Repeat("a.", 127) + "com from 192.168.1.10"
	if _, _, ok := ParseResolverLogLine(longName); ok {
		t.Fatal("resolver qname over 253 bytes accepted")
	}
	ip, q, ok := ParseResolverLogLine("dnsmasq[1]: query[AAAA] example.com from 2001:0db8::0001")
	if !ok || ip != "2001:db8::1" || q != "example.com" {
		t.Fatalf("IPv6 client canonicalization = %q %q ok=%v", ip, q, ok)
	}
}

func TestObserveDNSRejectsOversizedNameWithoutQueueing(t *testing.T) {
	tb := NewTable(4, func(Record) {})
	tb.ObserveDNS("10.0.0.5", strings.Repeat("a", maxDNSQnameLen+1), time.Unix(1700000000, 0))
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if n := len(tb.dnsPend); n != 0 {
		t.Fatalf("invalid DNS name queued under %d clients", n)
	}
}

func TestParseNfConntrackRejectsInvalidCounters(t *testing.T) {
	valid := "udp 17 59 src=10.0.0.5 dst=8.8.8.8 sport=53111 dport=53 packets=1 bytes=74 src=8.8.8.8 dst=10.0.0.5 sport=53 dport=53111 packets=1 bytes=140\n"
	bad := "tcp 6 120 ESTABLISHED src=10.0.0.5 dst=203.0.113.10 sport=51244 dport=443 packets=-1 bytes=60 src=203.0.113.10 dst=10.0.0.5 sport=443 dport=51244 packets=1 bytes=60\n" +
		"tcp 6 120 ESTABLISHED src=10.0.0.6 dst=203.0.113.11 sport=51245 dport=443 packets=abc bytes=60 src=203.0.113.11 dst=10.0.0.6 sport=443 dport=51245 packets=1 bytes=60\n" +
		"tcp 6 120 ESTABLISHED src=10.0.0.7 dst=203.0.113.12 sport=51246 dport=443 packets=1 bytes=9223372036854775807 src=203.0.113.12 dst=10.0.0.7 sport=443 dport=51246 packets=1 bytes=1\n"
	recs := ParseNfConntrack(valid + bad)
	if len(recs) != 1 || recs[0].SrcPort != 53111 || recs[0].Bytes != 214 {
		t.Fatalf("records = %+v, want only the valid line", recs)
	}
}

func TestProcNetListenerKeyedByIPAndUnknownStateSkipped(t *testing.T) {
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	content := header +
		// Listener on 192.168.1.10:8080 only.
		"   0: 0A01A8C0:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 00000000 100 0 0 10 0\n" +
		// Same port 8080 on another local IP is outbound, not inbound.
		"   1: 0500000A:1F90 057100CB:C350 01 00000000:00000000 00:00000000 00000000     0        0 2 1 00000000 100 0 0 10 0\n" +
		// Exact listener match is inbound.
		"   2: 0A01A8C0:1F90 057100CB:C351 01 00000000:00000000 00:00000000 00000000     0        0 3 1 00000000 100 0 0 10 0\n" +
		// Unknown state code must not become an invented flow.
		"   3: 0A01A8C0:9C40 057100CB:01BB 0D 00000000:00000000 00:00000000 00000000     0        0 4 1 00000000 100 0 0 10 0\n"
	recs := ParseProcNet(content, "tcp")
	if len(recs) != 2 {
		t.Fatalf("records = %+v, want outbound cross-IP and exact inbound", recs)
	}
	out, in := recs[0], recs[1]
	if out.SrcIP != "10.0.0.5" || out.DstIP != "203.0.113.5" || out.Direction != DirOutbound {
		t.Fatalf("cross-IP listener port mis-oriented row = %+v", out)
	}
	if in.SrcIP != "203.0.113.5" || in.DstIP != "192.168.1.10" || in.Direction != DirInbound {
		t.Fatalf("exact listener row = %+v", in)
	}
}

func TestPollProcOnceClosesStaleEntryOnPartialSnapshotRead(t *testing.T) {
	var emitted []Record
	tb := NewTable(4, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	tb.Observe(recTuple("tcp", "10.0.0.5", 40000, "203.0.113.5", 443), t0)
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	readFile := func(path string) ([]byte, error) {
		switch path {
		case "/proc/net/tcp":
			return []byte(header), nil
		default:
			return nil, errors.New("permission denied")
		}
	}
	if _, err := PollProcOnce(readFile, tb, t0.Add(11*time.Second), 5*time.Second); err != nil {
		t.Fatalf("partial readable snapshot returned error: %v", err)
	}
	if len(emitted) != 1 || emitted[0].State != StateClosed || tb.Stats().Active != 0 {
		t.Fatalf("stale entry not closed on empty readable snapshot: emitted=%+v active=%d", emitted, tb.Stats().Active)
	}
	if _, _, err := ProcRecords(func(string) ([]byte, error) { return nil, errors.New("denied") }); err == nil {
		t.Fatal("total read failure did not return an error")
	}
}
