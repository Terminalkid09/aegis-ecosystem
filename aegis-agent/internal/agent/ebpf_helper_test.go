package agent

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary impersonate a collector that prints one line
// larger than streamEBPF's 1 MiB scanner cap. The helper path is os.Executable()
// and no flags are parsed before the env check, so the extra collector args are
// harmless.
func TestMain(m *testing.M) {
	switch os.Getenv("AEGIS_FAKE_EBPF_COLLECTOR") {
	case "1":
		payload := `{"event_type":"PROCESS_CREATED","pid":1,"pad":"` + strings.Repeat("x", 4<<20) + `"}` + "\n"
		_, _ = os.Stdout.WriteString(payload)
		os.Exit(0)
	case "clean-exit":
		payload := `{"schema_version":2,"event_type":"PROCESS_CREATED","pid":4242,"ppid":1,"comm":"curl","filename":"/usr/bin/curl","ts_ns":1710000000123456789,"boot_id":"boot-a"}` + "\n"
		_, _ = os.Stdout.WriteString(payload)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestStreamEBPFStopsCollectorWhenScannerFails(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AEGIS_FAKE_EBPF_COLLECTOR", "1")
	cfg := testConfig("http://127.0.0.1:1")
	cfg.EBPFCollector = exe
	cfg.EBPFObj = ""
	a := newWiringAgent(t, cfg, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		a.streamEBPF(ctx)
		close(done)
	}()
	// The stop path is the helper process being killed and reaped after the
	// scanner rejects the oversized line. The old 1.5 s budget measured host
	// scheduling under load, not the deadlock it was meant to detect; keep a
	// bounded guard for a real hang while allowing slow CI/laptop scheduling.
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		t.Fatal("streamEBPF deadlocked after the collector printed an oversized line")
	}
	if ctx.Err() != nil {
		t.Fatal("test context expired before the collector was stopped")
	}
	sensor := a.sensorState()
	detail, _ := sensor["last_error"].(string)
	if !strings.Contains(detail, "ebpf") {
		t.Fatalf("scanner failure was not declared: last_error=%q sensor=%v", detail, sensor)
	}
}
