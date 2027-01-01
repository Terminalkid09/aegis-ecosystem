package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

func TestPollResolverLogUsesConfigPathAndDisable(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "configured-dns.log")
	oldPath := resolverLogPath
	resolverLogPath = filepath.Join(dir, "platform-missing.log")
	t.Cleanup(func() { resolverLogPath = oldPath })

	writeLine := func(line string) {
		t.Helper()
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(line); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	var emitted []flow.Record
	table := flow.NewTable(8, func(r flow.Record) { emitted = append(emitted, r) })
	table.SetLocalIPs([]string{"192.168.1.10"})
	cfg := testConfig("http://127.0.0.1:1")
	cfg.ResolverLog = logPath
	a := &Agent{cfg: cfg, log: testLogger(), flowTable: table}
	t0 := time.Unix(1700000000, 0)
	writeLine("dnsmasq[1]: query[A] configured.example from 192.168.1.10\n")
	a.pollResolverLog(t0)
	table.Observe(flow.Record{
		Proto: "tcp", SrcIP: "192.168.1.10", SrcPort: 40000, DstIP: "203.0.113.10", DstPort: 443,
		State: flow.StateEstablished, Sensor: flow.SensorConntrack, CloseSeen: true,
	}, t0.Add(time.Second))
	if len(emitted) != 1 || emitted[0].DNSQname != "configured.example" {
		t.Fatalf("configured resolver path did not attach qname: %+v", emitted)
	}

	// Explicit disable must override both the config path and platform default.
	a.cfg.ResolverLog = "off"
	writeLine("dnsmasq[1]: query[A] disabled.example from 192.168.1.10\n")
	a.pollResolverLog(t0.Add(2 * time.Second))
	table.Observe(flow.Record{
		Proto: "tcp", SrcIP: "192.168.1.10", SrcPort: 40001, DstIP: "203.0.113.11", DstPort: 443,
		State: flow.StateEstablished, Sensor: flow.SensorConntrack, CloseSeen: true,
	}, t0.Add(3*time.Second))
	if len(emitted) != 2 || emitted[1].DNSQname != "" {
		t.Fatalf("disabled resolver path still attached qname: %+v", emitted)
	}
}
