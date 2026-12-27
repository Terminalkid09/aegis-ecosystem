package flow

import (
	"testing"
	"time"
)

func TestFlowKeyReversePairAndCanonicalMapKey(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"10.0.0.5"})

	out := recTuple("tcp", "10.0.0.5", 41000, "203.0.113.9", 443)
	back := recTuple("tcp", "203.0.113.9", 443, "10.0.0.5", 41000)
	if got, rev := out.key(), out.reverseKey(); got == rev {
		t.Fatalf("key and reverseKey collapsed: %+v", got)
	}
	if flowPairKeyOf(out.key(), out.reverseKey()) != flowPairKeyOf(back.key(), back.reverseKey()) {
		t.Fatal("pair key is not symmetric across both legs")
	}
	if !flowKeyLess(out.key(), out.reverseKey()) && !flowKeyLess(out.reverseKey(), out.key()) {
		t.Fatal("flowKeyLess is not a total order for distinct keys")
	}

	tb.Observe(out, t0)
	tb.Observe(back, t0.Add(time.Second))
	if st := tb.Stats(); st.Active != 1 {
		t.Fatalf("reverse leg created a second entry: %+v", st)
	}
	if n := assertLRUInvariants(t, tb); n != 1 {
		t.Fatalf("LRU nodes = %d, want 1", n)
	}
	// Closing either leg with consumers closes the canonical entry once.
	closed := back
	closed.CloseSeen = true
	tb.Observe(closed, t0.Add(2*time.Second))
	if len(emitted) != 1 || emitted[0].State != StateClosed || tb.Stats().Active != 0 {
		t.Fatalf("canonical close emitted=%+v active=%d", emitted, tb.Stats().Active)
	}
}

func TestDNSAccountingTracksTotalAtCapExpiryAndAmbiguous(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tb := NewTable(10, func(Record) {})
	tb.dnsCap = 2

	tb.ObserveDNS("10.0.0.1", "one.example", t0)
	tb.ObserveDNS("10.0.0.2", "two.example", t0)
	tb.ObserveDNS("10.0.0.3", "three.example", t0)
	st := tb.Stats()
	if st.DNSSampled != 1 || tb.dnsTotal != 2 || len(tb.dnsPend) != 2 {
		t.Fatalf("cap accounting: sampled=%d total=%d clients=%d", st.DNSSampled, tb.dnsTotal, len(tb.dnsPend))
	}

	// Expiring pending names must decrement dnsTotal so the cap does not
	// leak capacity for the rest of the process lifetime.
	tb.Tick(t0.Add(DNSCorrelationWindow + time.Second))
	st = tb.Stats()
	if st.DNSOrphan != 2 || tb.dnsTotal != 0 || len(tb.dnsPend) != 0 {
		t.Fatalf("expiry accounting: orphan=%d total=%d pending=%d", st.DNSOrphan, tb.dnsTotal, len(tb.dnsPend))
	}

	tb.ObserveDNS("10.0.0.1", "first.example", t0.Add(200*time.Second))
	tb.ObserveDNS("10.0.0.1", "second.example", t0.Add(200*time.Second))
	if tb.dnsTotal != 2 {
		t.Fatalf("dnsTotal = %d, want 2", tb.dnsTotal)
	}
	name := tb.takeDNSLocked("10.0.0.1", t0.Add(201*time.Second), true)
	st = tb.Stats()
	if name != "" || st.DNSAmbiguous != 2 || tb.dnsTotal != 0 || len(tb.dnsPend) != 0 {
		t.Fatalf("ambiguous accounting: name=%q ambiguous=%d total=%d pending=%d", name, st.DNSAmbiguous, tb.dnsTotal, len(tb.dnsPend))
	}
}

func TestSampledOutTTLAllowsFreshTupleAfterExpiry(t *testing.T) {
	base := time.Unix(1700000000, 0)
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"10.0.0.5"})
	tb.SetSampler(NewSampler(2))

	a := recTuple("tcp", "10.0.0.5", 42001, "203.0.113.9", 443)
	b := recTuple("tcp", "10.0.0.5", 42002, "203.0.113.9", 443)
	c := recTuple("tcp", "10.0.0.5", 42003, "203.0.113.9", 443)
	tb.Observe(a, base)
	tb.Observe(b, base)
	tb.Observe(c, base)
	if st := tb.Stats(); st.Sampled != 1 || st.Active != 2 {
		t.Fatalf("initial sampling stats = %+v, want sampled=1 active=2", st)
	}
	// Repeated observations of the sampled-out tuple inside the TTL must
	// not re-enter the sampler or change the sampled counter.
	for i := 1; i <= 3; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		tb.Observe(c, at)
		if st := tb.Stats(); st.Sampled != 1 || st.Active != 2 {
			t.Fatalf("lookup at +%ds changed stats: %+v", i, st)
		}
	}
	// After the TTL the tuple may be admitted again; no stale sampledOut
	// entry remains to block it.
	at := base.Add(sampledOutTTL + time.Second)
	tb.Observe(c, at)
	if st := tb.Stats(); st.Active != 3 || st.Sampled != 1 {
		t.Fatalf("after TTL stats = %+v, want active=3 sampled=1", st)
	}
	if _, ok := tb.sampledOut[c.key()]; ok {
		t.Fatal("stale sampledOut entry survived TTL expiry")
	}
}

func TestNoteSourceDropAccounting(t *testing.T) {
	tb := NewTable(4, func(Record) {})
	if st := tb.Stats(); st.SourceDropped != 0 {
		t.Fatalf("initial source dropped = %d", st.SourceDropped)
	}
	tb.noteSourceDrop()
	tb.noteSourceDrop()
	st := tb.Stats()
	if st.SourceDropped != 2 || st.Dropped != 0 || st.BadRecord != 0 {
		t.Fatalf("source drop accounting leaked into other counters: %+v", st)
	}
}
