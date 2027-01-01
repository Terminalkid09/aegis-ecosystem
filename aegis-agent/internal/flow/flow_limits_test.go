package flow

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSamplerRolloverHalvesFactorAndCapsAt64(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	s := NewSampler(2)
	for i := 0; i < 5; i++ {
		s.Allow(t0)
	}
	if f := s.Factor(); f != 4 {
		t.Fatalf("factor after 5 calls at ceiling 2 = %d, want 4", f)
	}
	s.Allow(t0.Add(time.Second))
	s.Allow(t0.Add(time.Second))
	if f := s.Factor(); f != 4 {
		t.Fatalf("factor inside first under-ceiling window = %d, want 4", f)
	}
	s.Allow(t0.Add(2 * time.Second))
	if f := s.Factor(); f != 2 {
		t.Fatalf("factor after one under-ceiling window = %d, want 2", f)
	}
	s.Allow(t0.Add(2 * time.Second))
	s.Allow(t0.Add(3 * time.Second))
	if f := s.Factor(); f != 1 {
		t.Fatalf("factor after two under-ceiling windows = %d, want 1", f)
	}

	capSampler := NewSampler(2)
	for i := 0; i < 140; i++ {
		capSampler.Allow(t0)
	}
	if f := capSampler.Factor(); f != 64 {
		t.Fatalf("capped factor = %d, want 64", f)
	}
	capSampler.Allow(t0.Add(time.Second))
	capSampler.Allow(t0.Add(time.Second))
	capSampler.Allow(t0.Add(2 * time.Second))
	if f := capSampler.Factor(); f != 32 {
		t.Fatalf("factor after halving from 64 = %d, want 32", f)
	}

	backward := NewSampler(2)
	for i := 0; i < 20; i++ {
		backward.Allow(t0)
	}
	if !backward.Allow(t0.Add(-time.Hour)) {
		t.Fatal("backward timestamp did not reset the sampler window")
	}
	if f := backward.Factor(); f < 1 || f > 64 || f&(f-1) != 0 {
		t.Fatalf("factor after backward reset = %d, want power of two in 1..64", f)
	}
}

func TestSamplerConcurrentNoCounterLoss(t *testing.T) {
	const goroutines = 8
	const perGoroutine = 500
	s := NewSampler(7)
	t0 := time.Unix(1700000000, 0)
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := 0
			for i := 0; i < perGoroutine; i++ {
				if s.Allow(t0) {
					n++
				}
			}
			allowed.Add(int64(n))
		}()
	}
	wg.Wait()
	total := int64(goroutines * perGoroutine)
	if got := allowed.Load() + s.Sampled; got != total {
		t.Fatalf("allowed %d + sampled %d = %d, want %d", allowed.Load(), s.Sampled, got, total)
	}
	if f := s.Factor(); f < 1 || f > 64 || f&(f-1) != 0 {
		t.Fatalf("concurrent factor = %d, want power of two in 1..64", f)
	}
}

func TestSampledOutTupleDoesNotReenterSampler(t *testing.T) {
	var emitted []Record
	tb := NewTable(16, func(r Record) { emitted = append(emitted, r) })
	tb.SetSampler(NewSampler(2))
	t0 := time.Unix(1700000000, 0)
	a := recTuple("tcp", "10.0.0.1", 10001, "203.0.113.10", 443)
	b := recTuple("tcp", "10.0.0.1", 10002, "203.0.113.10", 443)
	c := recTuple("tcp", "10.0.0.1", 10003, "203.0.113.10", 443)
	tb.Observe(a, t0)
	tb.Observe(b, t0)
	tb.Observe(c, t0) // third tuple in the window is sampled out once
	if st := tb.Stats(); st.Sampled != 1 || st.Active != 2 {
		t.Fatalf("initial sample stats = %+v, want sampled=1 active=2", st)
	}

	// A later update and the reverse leg of the same sampled-out tuple must
	// not consume the sampler counter or admit the flow mid-life.
	update := c
	update.State = StateEstablished
	update.Bytes = 100
	update.Packets = 2
	tb.Observe(update, t0.Add(time.Millisecond))
	reverse := recTuple("tcp", "203.0.113.10", 443, "10.0.0.1", 10003)
	reverse.State = StateEstablished
	tb.Observe(reverse, t0.Add(2*time.Millisecond))
	if st := tb.Stats(); st.Sampled != 1 || st.Active != 2 || st.Emitted != 0 {
		t.Fatalf("sampled-out tuple re-entered sampler: %+v emitted=%d", st, len(emitted))
	}

	// The destroy event clears the sampled-out marker without creating or
	// emitting a record.
	closed := c
	closed.State = StateClosed
	closed.CloseSeen = true
	closed.closeOnly = true
	tb.Observe(closed, t0.Add(3*time.Millisecond))
	if st := tb.Stats(); st.Sampled != 1 || st.Active != 2 || len(emitted) != 0 {
		t.Fatalf("sampled-out close changed table: %+v emitted=%d", st, len(emitted))
	}

	// A fresh tuple event after close is eligible for a new draw again.
	tb.Observe(c, t0.Add(4*time.Millisecond))
	st := tb.Stats()
	if st.Active != 3 || st.Sampled != 1 {
		t.Fatalf("fresh event after sampled-out close = %+v, want active=3 sampled=1", st)
	}
	tb.mu.Lock()
	ent, ok := tb.entries[flowPairKey(c)]
	label := ""
	if ok {
		label = ent.rec.Sampling
	}
	tb.mu.Unlock()
	if !ok || label != "sampled:1-in-2" {
		t.Fatalf("fresh sampled flow missing or unlabeled: ok=%t label=%q", ok, label)
	}
}

func TestSampledOutboundFlowDiscardsPendingDNS(t *testing.T) {
	t.Run("single query", func(t *testing.T) {
		var emitted []Record
		tb := NewTable(16, func(r Record) { emitted = append(emitted, r) })
		tb.SetLocalIPs([]string{"10.0.0.5"})
		tb.SetSampler(NewSampler(2))
		t0 := time.Unix(1700000000, 0)
		// Fill the admitted slice of the first sampler window.
		tb.Observe(recTuple("tcp", "10.0.0.5", 40001, "93.184.216.34", 443), t0)
		tb.Observe(recTuple("tcp", "10.0.0.5", 40002, "93.184.216.34", 443), t0)
		tb.ObserveDNS("10.0.0.5", "victim.example", t0)
		// Third new tuple in the window is sampled out; its pending name
		// must not survive for the next tuple.
		tb.Observe(recTuple("tcp", "10.0.0.5", 40003, "93.184.216.34", 443), t0)
		st := tb.Stats()
		if st.Sampled != 1 {
			t.Fatalf("sampled = %d, want 1", st.Sampled)
		}
		if st.DNSOrphan != 1 || st.DNSCorrelated != 0 {
			t.Fatalf("dns after sampled flow orphan=%d correlated=%d, want 1/0", st.DNSOrphan, st.DNSCorrelated)
		}
		next := recTuple("tcp", "10.0.0.5", 40004, "93.184.216.34", 443)
		got := closeFlow(t, tb, &emitted, next, t0)
		if got.DNSQname != "" {
			t.Fatalf("next flow inherited sampled-out qname %q", got.DNSQname)
		}
		if st := tb.Stats(); st.Active != 2 || st.DNSCorrelated != 0 {
			t.Fatalf("after next flow stats = %+v, want active 2 and no correlation", st)
		}
	})

	t.Run("ambiguous queries", func(t *testing.T) {
		var emitted []Record
		tb := NewTable(16, func(r Record) { emitted = append(emitted, r) })
		tb.SetLocalIPs([]string{"10.0.0.5"})
		tb.SetSampler(NewSampler(2))
		t0 := time.Unix(1700000000, 0)
		tb.Observe(recTuple("tcp", "10.0.0.5", 40011, "93.184.216.34", 443), t0)
		tb.Observe(recTuple("tcp", "10.0.0.5", 40012, "93.184.216.34", 443), t0)
		tb.ObserveDNS("10.0.0.5", "first.example", t0)
		tb.ObserveDNS("10.0.0.5", "second.example", t0)
		tb.Observe(recTuple("tcp", "10.0.0.5", 40013, "93.184.216.34", 443), t0)
		st := tb.Stats()
		if st.DNSAmbiguous != 2 || st.DNSOrphan != 0 || st.DNSCorrelated != 0 {
			t.Fatalf("dns after sampled ambiguous flow = %+v, want ambiguous 2", st)
		}
		next := recTuple("tcp", "10.0.0.5", 40014, "93.184.216.34", 443)
		got := closeFlow(t, tb, &emitted, next, t0)
		if got.DNSQname != "" {
			t.Fatalf("next flow inherited ambiguous qname %q", got.DNSQname)
		}
		st = tb.Stats()
		if st.DNSAmbiguous != 2 || st.DNSOrphan != 0 || st.DNSCorrelated != 0 {
			t.Fatalf("ambiguous queries survived sampled flow: %+v", st)
		}
	})
}

func TestTableLimitsDuplicatesExpiryAndInvalid(t *testing.T) {
	var emitted []Record
	tb := NewTable(2, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	a := recTuple("tcp", "10.0.0.1", 41001, "203.0.113.10", 443)
	b := recTuple("tcp", "10.0.0.1", 41002, "203.0.113.10", 443)
	c := recTuple("tcp", "10.0.0.1", 41003, "203.0.113.10", 443)
	tb.Observe(a, t0)
	updated := a
	updated.Bytes, updated.Packets = 900, 5
	tb.Observe(updated, t0.Add(time.Second))
	reverse := recTuple("tcp", a.DstIP, a.DstPort, a.SrcIP, a.SrcPort)
	reverse.Bytes, reverse.Packets = 700, 3
	tb.Observe(reverse, t0.Add(2*time.Second))
	if st := tb.Stats(); st.Active != 1 || st.Evicted != 0 || st.Dropped != 0 || st.BadRecord != 0 {
		t.Fatalf("duplicate/reverse update changed limits: %+v", st)
	}
	tb.Observe(b, t0.Add(3*time.Second))
	tb.Observe(c, t0.Add(4*time.Second))
	if len(emitted) != 1 || emitted[0].SrcPort != a.SrcPort || emitted[0].State != StateExpired || !emitted[0].Truncated {
		t.Fatalf("cap eviction = %+v, want truncated expired a=%d", emitted, a.SrcPort)
	}
	if len(emitted) == 1 && (emitted[0].Bytes != 900 || emitted[0].Packets != 5) {
		t.Fatalf("evicted counters = bytes %d packets %d, want 900/5", emitted[0].Bytes, emitted[0].Packets)
	}
	tb.Observe(Record{Proto: "tcp"}, t0.Add(5*time.Second))
	tb.Observe(Record{Proto: "udp", SrcIP: "10.0.0.1", SrcPort: 41004, DstIP: "203.0.113.10"}, t0.Add(5*time.Second))
	if len(emitted) != 1 {
		t.Fatalf("invalid records emitted %d events, want 1 total", len(emitted))
	}
	st := tb.Stats()
	if st.Active != 2 || st.Evicted != 1 || st.BadRecord != 2 || st.Dropped != 2 {
		t.Fatalf("invalid records stats = %+v, want active 2 evicted 1 bad 2 dropped 2", st)
	}
	tb.Tick(t0.Add(303 * time.Second))
	expired := 0
	for _, rec := range emitted[1:] {
		if rec.State == StateExpired && !rec.Truncated {
			expired++
		}
	}
	if expired != 1 || tb.Stats().Active != 1 {
		t.Fatalf("expiry at protocol timeout expired=%d active=%d emitted=%+v", expired, tb.Stats().Active, emitted)
	}
	if n := assertLRUInvariants(t, tb); n != 1 {
		t.Fatalf("LRU nodes = %d, want 1", n)
	}
}

func TestObserveSnapshotClosesAtSecondMissingPoll(t *testing.T) {
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	live := recTuple("tcp", "10.0.0.1", 4000, "10.0.0.2", 443)
	tb.ObserveSnapshot([]Record{live}, t0, 5*time.Second)
	tb.ObserveSnapshot(nil, t0.Add(5*time.Second), 5*time.Second)
	if len(emitted) != 0 {
		t.Fatalf("closed after one missing poll: %+v", emitted)
	}
	tb.ObserveSnapshot(nil, t0.Add(10*time.Second), 5*time.Second)
	if len(emitted) != 1 || emitted[0].State != StateClosed || tb.Stats().Active != 0 {
		t.Fatalf("second missing poll emitted=%+v active=%d, want one closed", emitted, tb.Stats().Active)
	}
}

func TestClosedFlowSuppressionCoversCanonicalCap(t *testing.T) {
	const flows = 2050 // > recentCloseCap/2 when both orientations were stored
	var emitted []Record
	tb := NewTable(8, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	records := make([]Record, 0, flows)
	for i := 0; i < flows; i++ {
		rec := recTuple("tcp", "10.0.0.1", 42000+i, "203.0.113.10", 443)
		tb.Observe(rec, t0)
		closed := rec
		closed.CloseSeen = true
		tb.Observe(closed, t0)
		records = append(records, rec)
	}
	if len(emitted) != flows || tb.Stats().Active != 0 {
		t.Fatalf("closed flows emitted=%d active=%d, want %d/0", len(emitted), tb.Stats().Active, flows)
	}
	tb.mu.Lock()
	remembered := len(tb.recentClose)
	tb.mu.Unlock()
	if remembered != flows {
		t.Fatalf("canonical recentClose entries = %d, want %d (cap %d)", remembered, flows, recentCloseCap)
	}
	for _, rec := range records {
		ack := rec
		ack.CloseSeen = false
		ack.FinSeen = false
		tb.Observe(ack, t0.Add(time.Second))
		rev := recTuple("tcp", rec.DstIP, rec.DstPort, rec.SrcIP, rec.SrcPort)
		tb.Observe(rev, t0.Add(time.Second))
	}
	if st := tb.Stats(); st.Active != 0 || st.Emitted != int64(flows) {
		t.Fatalf("trailing ACKs created phantom flows: %+v", st)
	}
	syn := records[0]
	syn.SynSeen = true
	tb.Observe(syn, t0.Add(2*time.Second))
	if st := tb.Stats(); st.Active != 1 {
		t.Fatalf("fresh SYN after close not admitted: %+v", st)
	}
}

func TestClosedFlowSuppressionCapAndPrune(t *testing.T) {
	const flows = recentCloseCap + 20
	var emitted atomic.Int64
	tb := NewTable(8, func(Record) { emitted.Add(1) })
	t0 := time.Unix(1700000000, 0)
	first := recTuple("tcp", "10.0.0.1", 45000, "203.0.113.10", 443)
	var last Record
	for i := 0; i < flows; i++ {
		rec := recTuple("tcp", "10.0.0.1", 45000+i, "203.0.113.10", 443)
		tb.Observe(rec, t0)
		closed := rec
		closed.CloseSeen = true
		tb.Observe(closed, t0)
		if i == 0 {
			first = rec
		}
		last = rec
	}
	tb.mu.Lock()
	remembered := len(tb.recentClose)
	tb.mu.Unlock()
	if remembered > recentCloseCap {
		t.Fatalf("recentClose size %d exceeds cap %d", remembered, recentCloseCap)
	}
	if remembered == 0 {
		t.Fatal("recentClose is empty after closes")
	}
	ack := last
	ack.CloseSeen = false
	tb.Observe(ack, t0.Add(time.Second))
	if st := tb.Stats(); st.Active != 0 {
		t.Fatalf("newest closed flow trailing ACK created %d active entries", st.Active)
	}
	syn := last
	syn.SynSeen = true
	tb.Observe(syn, t0.Add(2*time.Second))
	if st := tb.Stats(); st.Active != 1 {
		t.Fatalf("fresh SYN after closed cap not admitted: %+v", st)
	}
	// Evicted oldest suppression may reappear after the cap, never grows
	// the map or changes the bound.
	oldAck := first
	oldAck.CloseSeen = false
	tb.Observe(oldAck, t0.Add(time.Second))
	tb.mu.Lock()
	afterOld := len(tb.recentClose)
	tb.mu.Unlock()
	if afterOld > recentCloseCap {
		t.Fatalf("recentClose grew past cap: %d", afterOld)
	}
	if emitted.Load() < int64(flows) {
		t.Fatalf("closed flows emitted %d, want at least %d", emitted.Load(), flows)
	}
	tb.Tick(t0.Add(postCloseSuppressWindow + 2*time.Second))
	tb.mu.Lock()
	pruned := len(tb.recentClose)
	tb.mu.Unlock()
	if pruned != 0 {
		t.Fatalf("recentClose not pruned after suppress window: %d", pruned)
	}
	_ = emitted.Load()
}

func TestEnrichRequiresUniqueRemoteMatch(t *testing.T) {
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"192.168.1.10"})
	t0 := time.Unix(1700000000, 0)
	one := recTuple("tcp", "203.0.113.5", 443, "192.168.1.10", 50001)
	two := recTuple("tcp", "203.0.113.5", 443, "192.168.1.10", 50002)
	tb.Observe(one, t0)
	tb.Observe(two, t0)
	if got := tb.EnrichByDst("203.0.113.5", 443, 777, "server.exe"); got != 0 {
		t.Fatalf("ambiguous enrichment changed %d entries, want 0", got)
	}
	tb.mu.Lock()
	for _, ent := range tb.entries {
		if ent.rec.OwnerPID != 0 || ent.rec.OwnerProcess != "" {
			tb.mu.Unlock()
			t.Fatalf("ambiguous enrichment invented owner: %+v", ent.rec)
		}
	}
	tb.mu.Unlock()
	closed := one
	closed.CloseSeen = true
	tb.Observe(closed, t0.Add(time.Second))
	if got := tb.EnrichByDst("203.0.113.5", 443, 777, "server.exe"); got != 1 {
		t.Fatalf("unique enrichment changed %d entries, want 1", got)
	}
	tb.mu.Lock()
	for _, ent := range tb.entries {
		if ent.rec.OwnerPID != 777 || ent.rec.OwnerProcess != "server.exe" {
			tb.mu.Unlock()
			t.Fatalf("unique enrichment missed remaining owner: %+v", ent.rec)
		}
	}
	tb.mu.Unlock()
	if got := tb.EnrichByDst("203.0.113.5", 443, 888, "other.exe"); got != 0 {
		t.Fatalf("second enrichment overwrote existing owner: changed %d", got)
	}
	if got := tb.EnrichByDst("198.51.100.1", 1234, 999, "none.exe"); got != 0 {
		t.Fatalf("enrichment without remote match changed %d entries", got)
	}
	_ = emitted
}

func TestTableConcurrentSamplingInvalidAndTick(t *testing.T) {
	var emitted int64
	tb := NewTable(64, func(Record) { atomic.AddInt64(&emitted, 1) })
	tb.SetSampler(NewSampler(10))
	tb.SetLocalIPs([]string{"10.0.0.5"})
	t0 := time.Unix(1700000000, 0)
	const goroutines = 6
	const perGoroutine = 500
	var invalid atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				now := t0.Add(time.Duration(i) * time.Millisecond)
				switch i % 10 {
				case 0:
					invalid.Add(1)
					tb.Observe(Record{Proto: "tcp"}, now)
				case 1:
					tb.ObserveDNS("10.0.0.5", "q.example", now)
				default:
					rec := recTuple("tcp", "10.0.0.5", 43000+(gid*perGoroutine+i)%1000, "203.0.113.10", 443)
					if i%7 == 0 {
						rec.CloseSeen = true
					}
					tb.Observe(rec, now)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			tb.Tick(t0.Add(time.Duration(i) * 10 * time.Millisecond))
		}
	}()
	wg.Wait()
	st := tb.Stats()
	if st.Active > 64 {
		t.Fatalf("active %d exceeds cap 64", st.Active)
	}
	if st.BadRecord != invalid.Load() || st.Dropped != invalid.Load() {
		t.Fatalf("bad=%d dropped=%d, want %d", st.BadRecord, st.Dropped, invalid.Load())
	}
	if st.Sampled == 0 || st.SampleFactor < 1 || st.SampleFactor > 64 || st.SampleFactor&(st.SampleFactor-1) != 0 {
		t.Fatalf("sampling stats invalid: %+v", st)
	}
	tb.mu.Lock()
	pending := 0
	for _, list := range tb.dnsPend {
		pending += len(list)
	}
	tb.mu.Unlock()
	if pending > 4096 {
		t.Fatalf("pending DNS names %d exceed cap 4096", pending)
	}
	if n := assertLRUInvariants(t, tb); n != st.Active {
		t.Fatalf("LRU nodes = %d, active = %d", n, st.Active)
	}
	if emitted != st.Evicted {
		// Closes, expiries and evictions all emit; emitted must at least
		// cover every eviction and never be zero under this load.
		if atomic.LoadInt64(&emitted) < st.Evicted {
			t.Fatalf("emitted %d < evicted %d", emitted, st.Evicted)
		}
	}
}

func TestRecordValidRejectsMalformedValues(t *testing.T) {
	valid := []Record{
		recTuple("tcp", "10.0.0.1", 4000, "203.0.113.10", 443),
		recTuple("udp", "2001:db8::1", 4000, "2001:db8::2", 53),
		{Proto: "icmp", SrcIP: "10.0.0.1", DstIP: "203.0.113.10"},
	}
	for i, rec := range valid {
		if !rec.Valid() {
			t.Fatalf("valid case %d rejected: %+v", i, rec)
		}
	}
	base := recTuple("tcp", "10.0.0.1", 4000, "203.0.113.10", 443)
	invalid := []struct {
		name string
		rec  Record
	}{
		{"empty src", func() Record { r := base; r.SrcIP = ""; return r }()},
		{"bad src", func() Record { r := base; r.SrcIP = "not-an-ip"; return r }()},
		{"bad dst", func() Record { r := base; r.DstIP = "10.0.0.999"; return r }()},
		{"zoned ipv6", func() Record { r := base; r.SrcIP = "fe80::1%eth0"; r.DstIP = "2001:db8::1"; return r }()},
		{"port zero", func() Record { r := base; r.SrcPort = 0; return r }()},
		{"port high", func() Record { r := base; r.DstPort = 65536; return r }()},
		{"negative bytes", func() Record { r := base; r.Bytes = -1; return r }()},
		{"negative packets", func() Record { r := base; r.Packets = -1; return r }()},
		{"bad proto", func() Record { r := base; r.Proto = "gre"; return r }()},
		{"bad direction", func() Record { r := base; r.Direction = "sideways"; return r }()},
		{"bad sensor", func() Record { r := base; r.Sensor = "magic"; return r }()},
		{"bad state", func() Record { r := base; r.State = "stale"; return r }()},
		{"icmp with ports", Record{Proto: "icmp", SrcIP: "10.0.0.1", DstIP: "203.0.113.10", SrcPort: 1}},
	}
	for _, tc := range invalid {
		if tc.rec.Valid() {
			t.Errorf("%s accepted: %+v", tc.name, tc.rec)
		}
	}
	var emitted []Record
	tb := NewTable(4, func(r Record) { emitted = append(emitted, r) })
	tb.Observe(invalid[2].rec, time.Unix(1700000000, 0))
	if len(emitted) != 0 || tb.Stats().BadRecord != 1 || tb.Stats().Dropped != 1 {
		t.Fatalf("invalid record reached table: emitted=%d stats=%+v", len(emitted), tb.Stats())
	}
}

func TestSYNRetransmitStaysNewUntilEstablished(t *testing.T) {
	tb := NewTable(4, func(Record) {})
	t0 := time.Unix(1700000000, 0)
	syn := Record{
		Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 40000, DstIP: "203.0.113.10", DstPort: 443,
		Sensor: SensorConntrack, State: StateNew, Packets: 2, Bytes: 120,
	}
	tb.Observe(syn, t0)
	tb.mu.Lock()
	if len(tb.entries) != 1 {
		tb.mu.Unlock()
		t.Fatalf("active entries = %d, want 1", len(tb.entries))
	}
	var ent *entry
	for _, e := range tb.entries {
		ent = e
	}
	state := ent.rec.State
	tb.mu.Unlock()
	if state != StateNew {
		t.Fatalf("SYN retransmit promoted state to %q, want new", state)
	}
	est := syn
	est.State, est.Packets, est.Bytes = StateEstablished, 3, 180
	tb.Observe(est, t0.Add(time.Second))
	tb.mu.Lock()
	state = ent.rec.State
	tb.mu.Unlock()
	if state != StateEstablished {
		t.Fatalf("established update left state %q", state)
	}
}

func TestOwnerIdentityMergeNeverMixesPIDAndName(t *testing.T) {
	tb := NewTable(4, func(Record) {})
	t0 := time.Unix(1700000000, 0)
	rec := recTuple("tcp", "10.0.0.1", 4000, "203.0.113.10", 443)
	rec.OwnerPID, rec.OwnerProcess = 100, ""
	tb.Observe(rec, t0)
	other := rec
	other.OwnerPID, other.OwnerProcess = 200, "other.exe"
	tb.Observe(other, t0.Add(time.Second))
	noPID := rec
	noPID.OwnerPID, noPID.OwnerProcess = 0, "guessed.exe"
	tb.Observe(noPID, t0.Add(2*time.Second))
	same := rec
	same.OwnerPID, same.OwnerProcess = 100, "chrome.exe"
	tb.Observe(same, t0.Add(3*time.Second))
	tb.mu.Lock()
	defer tb.mu.Unlock()
	ent := tb.lruTail
	if ent == nil || ent.rec.OwnerPID != 100 || ent.rec.OwnerProcess != "chrome.exe" {
		t.Fatalf("merged owner = %+v, want pid 100 chrome.exe", ent)
	}
}

func TestEnrichTCPOnlyAndNeverCrossAttachesPID(t *testing.T) {
	var emitted []Record
	tb := NewTable(8, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"10.0.0.5"})
	t0 := time.Unix(1700000000, 0)
	udp := recTuple("udp", "10.0.0.5", 50000, "203.0.113.10", 443)
	tb.Observe(udp, t0)
	if got := tb.EnrichByDst("203.0.113.10", 443, 777, "dns.exe"); got != 0 {
		t.Fatalf("UDP flow enriched by TCP connect attempt: changed=%d", got)
	}
	tcp := recTuple("tcp", "10.0.0.5", 50001, "203.0.113.10", 443)
	tcp.OwnerPID = 100
	tb.Observe(tcp, t0)
	if got := tb.EnrichByDst("203.0.113.10", 443, 200, "browser.exe"); got != 0 {
		t.Fatalf("conflicting PID enrichment changed %d entries", got)
	}
	if got := tb.EnrichByDst("203.0.113.10", 443, 0, "nobody.exe"); got != 0 {
		t.Fatalf("PID-less enrichment changed %d entries", got)
	}
	if got := tb.EnrichByDst("203.0.113.10", 443, 100, "browser.exe"); got != 1 {
		t.Fatalf("same-PID enrichment changed %d entries, want 1", got)
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	for _, ent := range tb.entries {
		if ent.rec.Proto == "udp" && (ent.rec.OwnerPID != 0 || ent.rec.OwnerProcess != "") {
			t.Fatalf("UDP owner polluted: %+v", ent.rec)
		}
		if ent.rec.Proto == "tcp" && (ent.rec.OwnerPID != 100 || ent.rec.OwnerProcess != "browser.exe") {
			t.Fatalf("TCP owner wrong: %+v", ent.rec)
		}
	}
	_ = emitted
}

func TestConntrackReopenAfterCloseIsNotSuppressed(t *testing.T) {
	var emitted []Record
	tb := NewTable(8, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	live := Record{
		Proto: "udp", SrcIP: "10.0.0.5", SrcPort: 53000, DstIP: "203.0.113.5", DstPort: 53,
		Sensor: SensorConntrack, Direction: DirOutbound, State: StateEstablished, Packets: 1, Bytes: 60,
	}
	tb.Observe(live, t0)
	closed := live
	closed.State, closed.CloseSeen = StateClosed, true
	tb.Observe(closed, t0.Add(time.Second))
	if len(emitted) != 1 || emitted[0].State != StateClosed || tb.Stats().Active != 0 {
		t.Fatalf("close = %+v active=%d", emitted, tb.Stats().Active)
	}
	fresh := live
	fresh.Packets, fresh.Bytes = 1, 80
	tb.Observe(fresh, t0.Add(2*time.Second))
	if st := tb.Stats(); st.Active != 1 {
		t.Fatalf("new conntrack flow after close was suppressed: %+v", st)
	}
	freshClose := fresh
	freshClose.State, freshClose.CloseSeen = StateClosed, true
	tb.Observe(freshClose, t0.Add(3*time.Second))
	if len(emitted) != 2 {
		t.Fatalf("second conntrack close emitted %d records, want 2", len(emitted))
	}
}
