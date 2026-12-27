package flow

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestRouterProfileTransitAndResolverLogSurrogate exercises the router-profile
// behavior available without real OpenWrt hardware: transit classification for
// LAN->WAN traffic, local outbound classification, resolver-log tailing and
// heuristic qname correlation onto a LAN client's new transit flow.
func TestRouterProfileTransitAndResolverLogSurrogate(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	tb := NewTable(16, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"192.168.1.1", "2001:db8:lan::1"})
	tb.SetTransitEnabled(true)

	logPath := filepath.Join(t.TempDir(), "dnsmasq.log")
	logData := "dnsmasq[1]: query[A] lan-client.example from 192.168.1.50\n"
	if err := os.WriteFile(logPath, []byte(logData), 0o600); err != nil {
		t.Fatal(err)
	}
	var state ResolverLogState
	queries, skipped, err := TailResolverLog(logPath, &state)
	if err != nil || skipped != 0 || len(queries) != 1 {
		t.Fatalf("resolver tailer: queries=%+v skipped=%d err=%v", queries, skipped, err)
	}
	for _, q := range queries {
		tb.ObserveDNS(q.ClientIP, q.Qname, t0)
	}

	lanClient := recTuple("tcp", "192.168.1.50", 42000, "203.0.113.9", 443)
	tb.Observe(lanClient, t0.Add(time.Second))
	tb.mu.Lock()
	var transit Record
	found := false
	for _, ent := range tb.entries {
		if ent.rec.SrcIP == "192.168.1.50" && ent.rec.DstIP == "203.0.113.9" {
			transit = ent.rec
			found = true
		}
	}
	tb.mu.Unlock()
	if !found {
		t.Fatal("transit flow not admitted")
	}
	if transit.Direction != DirTransit {
		t.Fatalf("router LAN->WAN direction = %q, want transit", transit.Direction)
	}
	if transit.DNSQname != "lan-client.example" {
		t.Fatalf("router transit DNSQname = %q, want lan-client.example", transit.DNSQname)
	}
	st := tb.Stats()
	if st.DNSCorrelated != 1 || st.DNSOrphan != 0 || st.DNSAmbiguous != 0 {
		t.Fatalf("router DNS stats = %+v, want 1 correlated", st)
	}

	// A router-originated flow to a non-local destination stays outbound and
	// does not inherit a consumed or unrelated qname.
	routerOut := recTuple("udp", "192.168.1.1", 5353, "198.51.100.10", 53)
	tb.Observe(routerOut, t0.Add(2*time.Second))
	tb.mu.Lock()
	for _, ent := range tb.entries {
		if ent.rec.SrcIP == "192.168.1.1" && ent.rec.DstIP == "198.51.100.10" {
			if ent.rec.Direction != DirOutbound || ent.rec.DNSQname != "" {
				t.Fatalf("router local DNS flow = direction %q qname %q, want outbound/empty", ent.rec.Direction, ent.rec.DNSQname)
			}
		}
	}
	tb.mu.Unlock()

	// Ambiguous LAN queries stay unnattached on a later transit flow.
	if err := os.WriteFile(logPath, []byte("dnsmasq[1]: query[A] a.example from 192.168.1.60\ndnsmasq[1]: query[A] b.example from 192.168.1.60\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state = ResolverLogState{}
	queries, _, err = TailResolverLog(logPath, &state)
	if err != nil || len(queries) != 2 {
		t.Fatalf("second resolver tail: %+v err=%v", queries, err)
	}
	for _, q := range queries {
		tb.ObserveDNS(q.ClientIP, q.Qname, t0.Add(3*time.Second))
	}
	tb.Observe(recTuple("tcp", "192.168.1.60", 42001, "203.0.113.9", 443), t0.Add(4*time.Second))
	tb.mu.Lock()
	for _, ent := range tb.entries {
		if ent.rec.SrcIP == "192.168.1.60" {
			if ent.rec.Direction != DirTransit || ent.rec.DNSQname != "" {
				t.Fatalf("ambiguous router flow = direction %q qname %q", ent.rec.Direction, ent.rec.DNSQname)
			}
		}
	}
	tb.mu.Unlock()
	if st := tb.Stats(); st.DNSAmbiguous != 2 {
		t.Fatalf("ambiguous router DNS count = %d, want 2", st.DNSAmbiguous)
	}
	tb.Tick(t0.Add(2 * time.Minute))
	if len(emitted) == 0 {
		t.Fatal("router surrogate flows did not produce emitted records")
	}
}
