package flow

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTableCapEvictionLoad(t *testing.T) {
	const extra = 500
	var emitted []Record
	tb := NewTable(CapEndpoint, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < CapEndpoint+extra; i++ {
		tb.Observe(recTuple("tcp", "10.0.0.1", 10000+i%50000, "10.0.0.2", 443), t0)
	}
	st := tb.Stats()
	if st.Active != CapEndpoint {
		t.Fatalf("active = %d, want endpoint cap %d", st.Active, CapEndpoint)
	}
	if st.Evicted != extra {
		t.Fatalf("evicted = %d, want %d", st.Evicted, extra)
	}
	if len(emitted) != extra {
		t.Fatalf("emitted = %d, want %d evictions", len(emitted), extra)
	}
	for i, r := range emitted {
		if r.State != StateExpired || !r.Truncated {
			t.Fatalf("eviction %d not marked expired+truncated: %+v", i, r)
		}
	}
}

func TestTableSamplingLoad(t *testing.T) {
	const total = 20000
	var emitted []Record
	tb := NewTable(CapEndpoint, func(r Record) { emitted = append(emitted, r) })
	tb.SetSampler(NewSampler(RateEndpoint))
	st0 := tb.Stats()
	if st0.SampleFactor != 1 {
		t.Fatalf("initial factor = %d, want 1", st0.SampleFactor)
	}
	t0 := time.Unix(1700000000, 0)
	start := time.Now()
	for i := 0; i < total; i++ {
		tb.Observe(recTuple("tcp", "10.0.0.1", 10000+i%50000, "10.0.0.2", 443), t0)
	}
	elapsed := time.Since(start)
	st := tb.Stats()
	if st.Sampled == 0 {
		t.Fatal("sampling counter stayed zero above 1000 new tuples/s")
	}
	if st.SampleFactor < 2 {
		t.Fatalf("sample factor = %d, want >= 2", st.SampleFactor)
	}
	admitted := int64(st.Active) + st.Evicted
	if admitted+st.Sampled != total {
		t.Fatalf("admitted %d + sampled %d != %d", admitted, st.Sampled, total)
	}
	if st.Active > CapEndpoint {
		t.Fatalf("active %d exceeds cap %d", st.Active, CapEndpoint)
	}
	if len(emitted) != int(st.Evicted) {
		t.Fatalf("emitted %d != evicted %d", len(emitted), st.Evicted)
	}
	t.Logf("synthetic %d new tuples in %v: admitted=%d sampled=%d evicted=%d factor=%d rate=%.0f records/s",
		total, elapsed, admitted, st.Sampled, st.Evicted, st.SampleFactor, float64(total)/elapsed.Seconds())
}

func TestFlowTableMemoryFootprint(t *testing.T) {
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	var emitted []Record
	tb := NewTable(CapEndpoint, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < CapEndpoint; i++ {
		tb.Observe(recTuple("tcp", "10.0.0.1", 10000+i, "203.0.113.10", 443), t0)
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if tb.Stats().Active != CapEndpoint {
		t.Fatalf("active = %d, want %d", tb.Stats().Active, CapEndpoint)
	}
	delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	_ = emitted
	t.Logf("retained heap delta for %d active flows: %d bytes (%.1f bytes/flow, synthetic)",
		CapEndpoint, delta, float64(delta)/float64(CapEndpoint))
}

func TestConcurrentObserveEnrichTick(t *testing.T) {
	var emitted int64
	tb := NewTable(512, func(r Record) { emitted++ })
	t0 := time.Unix(1700000000, 0)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				rec := recTuple("tcp", "10.0.0.1", 20000+(gid*2000+i)%30000, "203.0.113.10", 443)
				rec.CloseSeen = i%5 == 0
				tb.Observe(rec, t0.Add(time.Duration(i)*time.Millisecond))
			}
		}(g)
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			tb.EnrichByDst("203.0.113.10", 443, 100+i, "worker.exe")
			tb.ObserveDNS("10.0.0.1", "example.com", t0)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			tb.Tick(t0.Add(time.Duration(i) * time.Second))
		}
	}()
	wg.Wait()
	st := tb.Stats()
	if st.Active > 512 {
		t.Fatalf("active %d exceeds cap", st.Active)
	}
	if st.Emitted < 1 {
		t.Fatalf("no events emitted under concurrent load: %+v", st)
	}
}

func assertLRUInvariants(t *testing.T, tb *Table) int {
	t.Helper()
	tb.mu.Lock()
	defer tb.mu.Unlock()
	count := 0
	var prev *entry
	for ent := tb.lruHead; ent != nil; ent = ent.next {
		if ent.prev != prev {
			t.Fatalf("broken prev link at %+v", ent.mapKey)
		}
		if got, ok := tb.entries[ent.mapKey]; !ok || got != ent {
			t.Fatalf("LRU entry %+v not in table map", ent.mapKey)
		}
		count++
		if count > len(tb.entries) {
			t.Fatalf("LRU cycle: %d nodes for %d entries", count, len(tb.entries))
		}
		prev = ent
	}
	if prev != tb.lruTail {
		t.Fatalf("tail mismatch: walked %d, tail=%v", count, tb.lruTail != nil)
	}
	if count != len(tb.entries) {
		t.Fatalf("LRU has %d nodes, map has %d entries", count, len(tb.entries))
	}
	reverse := 0
	for ent := tb.lruTail; ent != nil; ent = ent.prev {
		reverse++
		if reverse > count {
			t.Fatalf("LRU reverse cycle")
		}
	}
	if reverse != count {
		t.Fatalf("LRU reverse walk %d != forward %d", reverse, count)
	}
	return count
}

func TestTableLRUFairnessUpdateAndReverseLeg(t *testing.T) {
	var emitted []Record
	tb := NewTable(3, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	a := recTuple("tcp", "10.0.0.1", 1001, "203.0.113.10", 443)
	b := recTuple("tcp", "10.0.0.1", 1002, "203.0.113.10", 443)
	c := recTuple("tcp", "10.0.0.1", 1003, "203.0.113.10", 443)
	d := recTuple("tcp", "10.0.0.1", 1004, "203.0.113.10", 443)
	e := recTuple("tcp", "10.0.0.1", 1005, "203.0.113.10", 443)
	f := recTuple("tcp", "10.0.0.1", 1006, "203.0.113.10", 443)
	tb.Observe(a, t0)
	tb.Observe(b, t0.Add(time.Second))
	tb.Observe(c, t0.Add(2*time.Second))
	// Refresh a: an old flow with recent traffic must not be evicted first.
	tb.Observe(a, t0.Add(3*time.Second))
	tb.Observe(d, t0.Add(4*time.Second))
	if len(emitted) != 1 || emitted[0].SrcPort != b.SrcPort {
		t.Fatalf("evicted %+v, want refreshed-oldest b=%d", emitted, b.SrcPort)
	}
	if tb.Stats().Active != 3 {
		t.Fatalf("active = %d, want 3", tb.Stats().Active)
	}
	// A reverse-leg observation refreshes the existing tuple without adding one.
	revC := recTuple("tcp", c.DstIP, c.DstPort, c.SrcIP, c.SrcPort)
	tb.Observe(revC, t0.Add(5*time.Second))
	if tb.Stats().Active != 3 {
		t.Fatalf("reverse leg changed active to %d", tb.Stats().Active)
	}
	tb.Observe(e, t0.Add(6*time.Second))
	if len(emitted) != 2 || emitted[1].SrcPort != a.SrcPort {
		t.Fatalf("evicted %+v, want a=%d after reverse touch", emitted, a.SrcPort)
	}
	// d was last seen at t0+4s, c (reverse) at t0+5s, e at t0+6s.
	tb.Observe(d, t0.Add(7*time.Second))
	tb.Observe(f, t0.Add(8*time.Second))
	if len(emitted) != 3 || emitted[2].SrcPort != c.SrcPort {
		t.Fatalf("evicted %+v, want c=%d", emitted, c.SrcPort)
	}
	if n := assertLRUInvariants(t, tb); n != 3 {
		t.Fatalf("LRU has %d nodes, want 3", n)
	}
}

func TestTableLRUExpiryAndCloseMaintainList(t *testing.T) {
	var emitted []Record
	tb := NewTable(3, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	a := recTuple("tcp", "10.0.0.1", 2001, "203.0.113.10", 443)
	b := recTuple("udp", "10.0.0.1", 2002, "203.0.113.10", 53)
	c := recTuple("tcp", "10.0.0.1", 2003, "203.0.113.10", 443)
	d := recTuple("udp", "10.0.0.1", 2004, "203.0.113.10", 53)
	e := recTuple("tcp", "10.0.0.1", 2005, "203.0.113.10", 443)
	tb.Observe(a, t0)
	tb.Observe(b, t0)
	tb.Observe(c, t0)
	tb.Tick(t0.Add(61 * time.Second))
	if len(emitted) != 1 || emitted[0].SrcPort != b.SrcPort || emitted[0].State != StateExpired {
		t.Fatalf("expiry = %+v, want UDP b expired", emitted)
	}
	if tb.Stats().Active != 2 {
		t.Fatalf("active after expiry = %d, want 2", tb.Stats().Active)
	}
	tb.Observe(d, t0.Add(61*time.Second))
	tb.Observe(e, t0.Add(62*time.Second))
	if len(emitted) != 2 || emitted[1].SrcPort != a.SrcPort || !emitted[1].Truncated {
		t.Fatalf("eviction after expiry = %+v, want truncated a", emitted)
	}
	assertLRUInvariants(t, tb)

	var closedEmitted []Record
	tb2 := NewTable(3, func(r Record) { closedEmitted = append(closedEmitted, r) })
	x := recTuple("tcp", "10.0.0.1", 3001, "203.0.113.10", 443)
	y := recTuple("tcp", "10.0.0.1", 3002, "203.0.113.10", 443)
	z := recTuple("tcp", "10.0.0.1", 3003, "203.0.113.10", 443)
	w := recTuple("tcp", "10.0.0.1", 3004, "203.0.113.10", 443)
	v := recTuple("tcp", "10.0.0.1", 3005, "203.0.113.10", 443)
	tb2.Observe(x, t0)
	tb2.Observe(y, t0.Add(time.Second))
	tb2.Observe(z, t0.Add(2*time.Second))
	closeY := y
	closeY.CloseSeen = true
	tb2.Observe(closeY, t0.Add(3*time.Second))
	if len(closedEmitted) != 1 || closedEmitted[0].SrcPort != y.SrcPort || closedEmitted[0].State != StateClosed {
		t.Fatalf("close = %+v, want closed y", closedEmitted)
	}
	tb2.Observe(w, t0.Add(4*time.Second))
	if len(closedEmitted) != 1 || tb2.Stats().Active != 3 {
		t.Fatalf("insert after close evicted wrongly: emitted=%+v stats=%+v", closedEmitted, tb2.Stats())
	}
	tb2.Observe(v, t0.Add(5*time.Second))
	if len(closedEmitted) != 2 || closedEmitted[1].SrcPort != x.SrcPort || !closedEmitted[1].Truncated {
		t.Fatalf("eviction after close = %+v, want x", closedEmitted)
	}
	assertLRUInvariants(t, tb2)
}

func TestTableLRUConcurrentUpdatesAndCap(t *testing.T) {
	const cap = 128
	var emitted int64
	tb := NewTable(cap, func(r Record) { atomic.AddInt64(&emitted, 1) })
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < cap; i++ {
		tb.Observe(recTuple("tcp", "10.0.0.1", 20000+i, "203.0.113.10", 443), t0)
	}
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 3000; i++ {
				now := t0.Add(time.Duration(i) * time.Millisecond)
				if i%3 == 0 {
					// Refresh a live entry; the same hot tuple is shared by
					// several writers to exercise concurrent moves in the LRU.
					tb.Observe(recTuple("tcp", "10.0.0.1", 20000+(i%cap), "203.0.113.10", 443), now)
					continue
				}
				port := 30000 + ((gid*3000 + i) % 30000)
				tb.Observe(recTuple("tcp", "10.0.0.1", port, "203.0.113.10", 443), now)
			}
		}(g)
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			// Stay inside the TCP idle timeout so this test isolates LRU
			// list integrity under concurrent inserts/updates/evictions.
			tb.Tick(t0.Add(time.Duration(i%5) * time.Second))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			tb.EnrichByDst("203.0.113.10", 443, 100+i, "worker.exe")
			tb.ObserveDNS("10.0.0.1", fmt.Sprintf("q%d.example", i), t0)
		}
	}()
	wg.Wait()
	st := tb.Stats()
	if st.Active != cap {
		t.Fatalf("active = %d, want cap %d", st.Active, cap)
	}
	if n := assertLRUInvariants(t, tb); n != cap {
		t.Fatalf("LRU nodes = %d, want %d", n, cap)
	}
	if got := atomic.LoadInt64(&emitted); got != st.Evicted {
		t.Fatalf("emitted=%d != evicted=%d with no closes or expiries", got, st.Evicted)
	}
}

func TestTableChurnBoundedNoSilentLoss(t *testing.T) {
	const capacity = 1024
	const total = capacity * 10
	var emitted int
	tb := NewTable(capacity, func(r Record) {
		if r.State != StateExpired || !r.Truncated {
			t.Errorf("eviction not marked expired+truncated: %+v", r)
		}
		emitted++
	})
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < total; i++ {
		tb.Observe(recTuple("tcp", "10.0.0.1", 1000+i, "203.0.113.10", 443), t0.Add(time.Duration(i)*time.Millisecond))
	}
	st := tb.Stats()
	if st.Active != capacity || st.Evicted != total-capacity || emitted != total-capacity {
		t.Fatalf("churn accounting active=%d evicted=%d emitted=%d, want %d/%d/%d",
			st.Active, st.Evicted, emitted, capacity, total-capacity, total-capacity)
	}
	if n := assertLRUInvariants(t, tb); n != capacity {
		t.Fatalf("LRU nodes = %d, want %d", n, capacity)
	}
	if tb.Stats().Dropped != 0 || tb.Stats().BadRecord != 0 {
		t.Fatalf("valid churn was dropped: %+v", tb.Stats())
	}
}

func TestFlowTableMemoryFootprintServerCap(t *testing.T) {
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	tb := NewTable(CapServer, func(Record) {})
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < CapServer; i++ {
		tb.Observe(recTuple("tcp", "10.0.0.1", 1000+(i%60000), "203.0.113.10", 443), t0)
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if tb.Stats().Active != CapServer {
		t.Fatalf("active = %d, want %d", tb.Stats().Active, CapServer)
	}
	if n := assertLRUInvariants(t, tb); n != CapServer {
		t.Fatalf("LRU nodes = %d, want %d", n, CapServer)
	}
	delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("retained heap delta for %d active flows: %d bytes (%.1f bytes/flow, synthetic)",
		CapServer, delta, float64(delta)/float64(CapServer))
}

func benchmarkObserveNewAtCap(b *testing.B, capacity int) {
	ips := make([]string, 256)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.0.%d.%d", i/40, i%40)
	}
	var emitted int64
	tb := NewTable(capacity, func(Record) { atomic.AddInt64(&emitted, 1) })
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < capacity; i++ {
		tb.Observe(recTuple("tcp", ips[i&255], 40000+(i>>8), "203.0.113.10", 443), t0)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tb.Observe(recTuple("tcp", ips[i&255], 1000+(i>>8), "203.0.113.10", 443), t0)
	}
	b.StopTimer()
	_ = emitted
}

func BenchmarkTableObserveAtCap4096(b *testing.B) {
	benchmarkObserveNewAtCap(b, CapEndpoint)
}

func BenchmarkTableObserveAtCap10000(b *testing.B) {
	benchmarkObserveNewAtCap(b, CapServer)
}

func benchmarkMixedAtCap(b *testing.B, capacity int) {
	ips := make([]string, 256)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.1.%d.%d", i/40, i%40)
	}
	var emitted int64
	tb := NewTable(capacity, func(Record) { atomic.AddInt64(&emitted, 1) })
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < capacity; i++ {
		tb.Observe(recTuple("tcp", ips[i&255], 40000+(i>>8), "203.0.113.10", 443), t0)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%4 == 0 {
			n := i / 4
			tb.Observe(recTuple("tcp", ips[n&255], 1000+(n>>8), "203.0.113.10", 443), t0)
			continue
		}
		// Mix includes reverse-leg updates on the same hot tuple.
		hot := 40000 + (i/4)%64
		if i%8 == 1 {
			tb.Observe(recTuple("tcp", "203.0.113.10", 443, ips[(i/4)%64&255], hot), t0)
		} else {
			tb.Observe(recTuple("tcp", ips[(i/4)%64&255], hot, "203.0.113.10", 443), t0)
		}
	}
	b.StopTimer()
	_ = emitted
}

func BenchmarkTableMixedAtCap4096(b *testing.B) {
	benchmarkMixedAtCap(b, CapEndpoint)
}

func BenchmarkTableMixedAtCap10000(b *testing.B) {
	benchmarkMixedAtCap(b, CapServer)
}

func BenchmarkTableObserveNew(b *testing.B) {
	var emitted []Record
	tb := NewTable(CapServer, func(r Record) { emitted = append(emitted, r) })
	t0 := time.Unix(1700000000, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tb.Observe(recTuple("tcp", "10.0.0.1", 1000+i%60000, "203.0.113.10", 443), t0)
	}
	_ = emitted
}

func BenchmarkTableObserveUpdate(b *testing.B) {
	tb := NewTable(CapServer, func(Record) {})
	t0 := time.Unix(1700000000, 0)
	rec := recTuple("tcp", "10.0.0.1", 40000, "203.0.113.10", 443)
	tb.Observe(rec, t0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tb.Observe(rec, t0)
	}
}

// BenchmarkParseConntrackMessage measures the per-entry cost of decoding
// one ctnetlink dump/event message (synthetic recorded shape, no kernel
// traffic). BenchmarkConntrackDumpRefresh pairs that decode with a table
// merge of the same tuple, the cost a periodic dump pays per live entry.
func BenchmarkParseConntrackMessage(b *testing.B) {
	msg := buildConntrackMsg()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := ParseConntrackMessage(msg); !ok {
			b.Fatal("message rejected")
		}
	}
}

func BenchmarkConntrackDumpRefresh(b *testing.B) {
	msg := buildConntrackMsg()
	tb := NewTable(CapServer, func(Record) {})
	t0 := time.Unix(1700000000, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec, ok := ParseConntrackMessage(msg)
		if !ok {
			b.Fatal("message rejected")
		}
		tb.Observe(rec, t0)
	}
}
