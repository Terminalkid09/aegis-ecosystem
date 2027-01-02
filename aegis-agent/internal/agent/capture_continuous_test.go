package agent

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/capture"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/identity"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

func TestRingConfigFromConfig(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.CaptureIface = " eth0 "
	cfg.CaptureSegmentDuration = 2 * time.Second
	cfg.CaptureSegmentBytes = 1 << 20
	cfg.CaptureMaxBytes = 2 << 20
	cfg.CaptureKeepSegments = 3
	got := ringConfigFromConfig(cfg)
	want := capture.RingConfig{
		Iface: "eth0", SegmentDuration: 2 * time.Second,
		SegmentBytes: 1 << 20, MaxBytes: 2 << 20, KeepSegments: 3,
	}
	if got != want {
		t.Fatalf("ring config = %+v, want %+v", got, want)
	}
}

func TestSensorStateReportsContinuousCapture(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.AgentHome = t.TempDir()
	cfg.CaptureContinuous = true
	cfg.CaptureIface = "lo"
	cfg.CaptureSegmentDuration = 2 * time.Second
	cfg.CaptureSegmentBytes = 1 << 20
	cfg.CaptureMaxBytes = 2 << 20
	cfg.CaptureKeepSegments = 3
	a := New(cfg, identity.NewStore(filepath.Join(cfg.AgentHome, "token.json")),
		transport.New(nil), fakeCollector{}, testLogger())
	ring, err := capture.NewRing(filepath.Join(cfg.AgentHome, "capture", "continuous"), ringConfigFromConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if !ring.WriteFrame(time.Now(), []byte{1, 2, 3, 4}) {
		t.Fatal("frame not written")
	}
	a.captureRing.Store(ring)
	state := a.sensorState()
	if state["capture_continuous"] != true {
		t.Fatalf("capture_continuous = %v, want true", state["capture_continuous"])
	}
	if state["capture_continuous_state"] != capture.RingStateRunning {
		t.Fatalf("capture_continuous_state = %v", state["capture_continuous_state"])
	}
	if state["capture_continuous_segments"] != 1 || state["capture_continuous_packets"] != 1 {
		t.Fatalf("capture counters = segments=%v packets=%v", state["capture_continuous_segments"], state["capture_continuous_packets"])
	}
	if bytes, _ := state["capture_continuous_bytes"].(int64); bytes < 24+16+4 {
		t.Fatalf("capture bytes = %v", state["capture_continuous_bytes"])
	}
	ring.Close()
}
