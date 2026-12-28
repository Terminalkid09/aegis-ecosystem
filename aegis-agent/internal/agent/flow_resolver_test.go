package agent

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

func TestPollResolverLogAdoptsQueriesAcrossRotationAndOversizedLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dnsmasq.log")
	oldPath := resolverLogPath
	resolverLogPath = path
	t.Cleanup(func() { resolverLogPath = oldPath })

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var emitted []flow.Record
	table := flow.NewTable(10, func(r flow.Record) { emitted = append(emitted, r) })
	table.SetLocalIPs([]string{"192.168.1.10", "10.0.0.5", "10.0.0.9"})
	a := &Agent{
		cfg:       testConfig("http://127.0.0.1:1"),
		client:    transport.New(nil),
		collector: fakeCollector{},
		log:       logger,
		flowTable: table,
	}
	t0 := time.Unix(1700000000, 0)
	writeResolver := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	appendResolver := func(content string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(content); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	observeClosed := func(src, dst, wantQname string, now time.Time) {
		t.Helper()
		before := len(emitted)
		table.Observe(flow.Record{
			Proto: "tcp", SrcIP: src, SrcPort: 40000, DstIP: dst, DstPort: 443,
			State: flow.StateEstablished, Sensor: flow.SensorConntrack, CloseSeen: true,
		}, now)
		if len(emitted) != before+1 {
			t.Fatalf("flow from %s did not emit: before=%d after=%d", src, before, len(emitted))
		}
		if got := emitted[len(emitted)-1].DNSQname; got != wantQname {
			t.Fatalf("flow from %s qname = %q, want %q", src, got, wantQname)
		}
	}

	writeResolver("Dec 13 10:00:00 router dnsmasq[912]: query[A] first.example from 192.168.1.10\n")
	// pushStarted=true is the case where the old wiring skipped the resolver
	// log entirely; the resolver must still run and adopt the query.
	a.pollFlows(t0, true)
	observeClosed("192.168.1.10", "203.0.113.10", "first.example", t0.Add(time.Second))

	oversized := strings.Repeat("x", flow.ResolverLogMaxLineBytes+16)
	appendResolver(oversized + "\n" +
		"Dec 13 10:00:01 router dnsmasq[912]: query[AAAA] second.example from 10.0.0.5\n")
	a.pollFlows(t0.Add(2*time.Second), true)
	if !strings.Contains(logs.String(), "linee troppo lunghe ignorate") {
		t.Fatalf("oversized resolver line was not logged at debug:\n%s", logs.String())
	}
	observeClosed("10.0.0.5", "203.0.113.20", "second.example", t0.Add(3*time.Second))
	// The first query was consumed and must not be replayed to a later flow
	// from the same client.
	observeClosed("192.168.1.10", "203.0.113.30", "", t0.Add(4*time.Second))

	// Replace the path with a different inode that is larger than the old
	// offset: only an inode-bound cursor resets and sees the new query.
	rotated := filepath.Join(dir, "dnsmasq.log.new")
	rotation := "Dec 13 10:00:02 router dnsmasq[9]: query[A] rotated.example from 10.0.0.9\n" +
		strings.Repeat("y", flow.ResolverLogMaxLineBytes+64) + "\n"
	if err := os.WriteFile(rotated, []byte(rotation), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(rotated, path); err != nil {
		t.Fatal(err)
	}
	a.pollFlows(t0.Add(5*time.Second), true)
	observeClosed("10.0.0.9", "203.0.113.40", "rotated.example", t0.Add(6*time.Second))
}

func TestPollResolverLogMissingFileIsNoop(t *testing.T) {
	oldPath := resolverLogPath
	resolverLogPath = filepath.Join(t.TempDir(), "missing.log")
	t.Cleanup(func() { resolverLogPath = oldPath })

	var emitted []flow.Record
	table := flow.NewTable(2, func(r flow.Record) { emitted = append(emitted, r) })
	a := &Agent{log: testLogger(), flowTable: table}
	a.pollFlows(time.Unix(1700000000, 0), true)
	a.flowTable.Observe(flow.Record{
		Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 40000, DstIP: "203.0.113.1", DstPort: 443,
		State: flow.StateEstablished, Sensor: flow.SensorProc, CloseSeen: true,
	}, time.Unix(1700000001, 0))
	if len(emitted) != 1 || emitted[0].DNSQname != "" {
		t.Fatalf("missing resolver log produced flow=%+v", emitted)
	}
}

func TestPollResolverLogDropsAmbiguousQueriesWithoutGuessing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dnsmasq.log")
	oldPath := resolverLogPath
	resolverLogPath = path
	t.Cleanup(func() { resolverLogPath = oldPath })

	content := "Dec 13 10:00:00 router dnsmasq[912]: query[A] first.example from 192.168.1.10\n" +
		"Dec 13 10:00:00 router dnsmasq[912]: query[AAAA] second.example from 192.168.1.10\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var emitted []flow.Record
	table := flow.NewTable(4, func(r flow.Record) { emitted = append(emitted, r) })
	table.SetLocalIPs([]string{"192.168.1.10"})
	a := &Agent{log: testLogger(), flowTable: table}
	t0 := time.Unix(1700000000, 0)
	a.pollFlows(t0, true)
	table.Observe(flow.Record{
		Proto: "tcp", SrcIP: "192.168.1.10", SrcPort: 40000, DstIP: "203.0.113.10", DstPort: 443,
		State: flow.StateEstablished, Sensor: flow.SensorConntrack, CloseSeen: true,
	}, t0.Add(time.Second))
	if len(emitted) != 1 {
		t.Fatalf("emitted = %d, want 1", len(emitted))
	}
	if emitted[0].DNSQname != "" {
		t.Fatalf("ambiguous resolver queries produced qname %q", emitted[0].DNSQname)
	}
	st := table.Stats()
	if st.DNSAmbiguous != 2 || st.DNSCorrelated != 0 {
		t.Fatalf("dns stats ambiguous=%d correlated=%d, want 2/0", st.DNSAmbiguous, st.DNSCorrelated)
	}
}

func TestPollResolverLogNoManagedSourceIsNoop(t *testing.T) {
	oldPath := resolverLogPath
	resolverLogPath = ""
	t.Cleanup(func() { resolverLogPath = oldPath })

	var emitted []flow.Record
	table := flow.NewTable(2, func(r flow.Record) { emitted = append(emitted, r) })
	a := &Agent{log: testLogger(), flowTable: table}
	a.pollResolverLog(time.Unix(1700000000, 0))
	a.flowTable.Observe(flow.Record{
		Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 40000, DstIP: "203.0.113.1", DstPort: 443,
		State: flow.StateEstablished, Sensor: flow.SensorProc, CloseSeen: true,
	}, time.Unix(1700000001, 0))
	if len(emitted) != 1 || emitted[0].DNSQname != "" {
		t.Fatalf("empty resolver path produced flow=%+v", emitted)
	}
}
