package flow

import (
	"runtime"
	"sync"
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
