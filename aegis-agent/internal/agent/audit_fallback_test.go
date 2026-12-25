package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/outbox"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/kernel"
)

func TestStreamEBPFFailureStartsAuditdFallbackSameRun(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AEGIS_FAKE_EBPF_COLLECTOR", "1")
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(auditPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig("http://127.0.0.1:1")
	cfg.EBPFCollector = exe
	cfg.EBPFObj = ""
	cfg.AuditdEnabled = true
	cfg.AuditLog = auditPath
	a := newWiringAgent(t, cfg, nil, nil)
	sender := &wiringSender{}
	a.guardOutbox = outbox.New(sender, nil, testLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		a.streamEBPF(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("streamEBPF did not stop after the collector failed")
	}
	sensor := a.sensorState()
	if sensor["mode"] != kernel.SensorFallback || sensor["auditd"] != true {
		t.Fatalf("eBPF failure did not declare fallback and start auditd: %+v", sensor)
	}
	if a.startAuditd(ctx, auditPath, true) {
		t.Fatal("second auditd tailer was started for the same run")
	}

	record := `type=SYSCALL msg=audit(1710000000.500:77): arch=c000003e syscall=59 success=yes exit=0 a0="/usr/bin/fallback" pid=5151 ppid=1 uid=0 auid=0 exe="/usr/bin/fallback"` + "\n" +
		`type=EXECVE msg=audit(1710000000.500:77): argc=1 a0="fallback"` + "\n"
	if err := os.WriteFile(auditPath, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		if err := a.guardOutbox.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		events := sender.decoded(t)
		for _, ev := range events {
			if ev["event_type"] == "PROCESS_CREATED" && ev["provenance"] == "auditd" && ev["pid"] == float64(5151) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("auditd fallback event was not emitted: %+v", events)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
