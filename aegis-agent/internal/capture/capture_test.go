package capture

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testManager(t *testing.T, free, total uint64) *Manager {
	t.Helper()
	m, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m.freeSpace = func(string) (uint64, uint64, error) { return free, total, nil }
	return m
}

func frameOf(n int) []byte { return bytes.Repeat([]byte{0xAB}, n) }

func TestSessionStopsAtPacketCap(t *testing.T) {
	m := testManager(t, 1<<30, 1<<31)
	s, err := m.Start("s1", "lo", "op@lab", "investigate", Config{Duration: time.Minute, MaxBytes: 1 << 20, MaxPackets: 3})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 3; i++ {
		if !s.WriteFrame(now, frameOf(60)) {
			t.Fatalf("frame %d refused before packet cap", i)
		}
	}
	if s.WriteFrame(now, frameOf(60)) {
		t.Fatal("fourth frame accepted past packet cap")
	}
	if s.CapHit() != "packets" || s.State() != StateCompleted || s.Packets() != 3 {
		t.Fatalf("state=%s cap=%q packets=%d", s.State(), s.CapHit(), s.Packets())
	}
}

func TestSessionStopsAtByteCap(t *testing.T) {
	m := testManager(t, 1<<30, 1<<31)
	// Header (24) + one 100-byte record (116) fits under 200; the
	// second crosses and must stop the session with nothing partial.
	s, err := m.Start("s2", "lo", "op@lab", "investigate", Config{Duration: time.Minute, MaxBytes: 200, MaxPackets: 100})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if !s.WriteFrame(now, frameOf(100)) {
		t.Fatal("first frame refused")
	}
	if s.WriteFrame(now, frameOf(100)) {
		t.Fatal("second frame accepted past byte cap")
	}
	if s.CapHit() != "bytes" || s.Packets() != 1 {
		t.Fatalf("cap=%q packets=%d", s.CapHit(), s.Packets())
	}
}

func TestSessionStopsAtDurationCap(t *testing.T) {
	m := testManager(t, 1<<30, 1<<31)
	s, err := m.Start("s3", "lo", "op@lab", "reason", Config{Duration: time.Second, MaxBytes: 1 << 20, MaxPackets: 100})
	if err != nil {
		t.Fatal(err)
	}
	if s.WriteFrame(s.EndsAt.Add(time.Second), frameOf(60)) {
		t.Fatal("frame after EndsAt accepted")
	}
	if s.CapHit() != "duration" {
		t.Fatalf("cap = %q, want duration", s.CapHit())
	}
}

func TestManagerRefusesWatermarkAndBusy(t *testing.T) {
	// 87.5% used -> refusal carrying the watermark numbers.
	m := testManager(t, 1<<27, 1<<30)
	if _, err := m.Start("w1", "lo", "op@lab", "reason", Config{}); err == nil ||
		!strings.Contains(err.Error(), "watermark") {
		t.Fatalf("watermark refusal = %v", err)
	}
	// Free space below max(2*cap, 128MiB floor) -> refusal too.
	m2 := testManager(t, 64<<20, 1<<31)
	if _, err := m2.Start("w2", "lo", "op@lab", "reason", Config{MaxBytes: 64 << 20}); err == nil {
		t.Fatal("low-free refusal missing")
	}
	// Busy: a second start while one runs is refused.
	m3 := testManager(t, 1<<31, 1<<31)
	s, err := m3.Start("b1", "lo", "op@lab", "reason", Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if _, err := m3.Start("b2", "lo", "op@lab", "reason", Config{}); err == nil {
		t.Fatal("second concurrent session accepted")
	}
}

func TestManagerRequiresAttribution(t *testing.T) {
	m := testManager(t, 1<<31, 1<<31)
	if _, err := m.Start("x", "lo", "", "reason", Config{}); err == nil {
		t.Fatal("session without actor accepted")
	}
	if _, err := m.Start("x", "lo", "op@lab", "", Config{}); err == nil {
		t.Fatal("session without reason accepted")
	}
}

func TestClampConfigBounds(t *testing.T) {
	cfg := ClampConfig(Config{Duration: time.Hour, MaxBytes: 1 << 40, MaxPackets: 1 << 30})
	if cfg.Duration != MaxDuration || cfg.MaxBytes != MaxBytes || cfg.MaxPackets != MaxPackets {
		t.Fatalf("clamped = %+v", cfg)
	}
}

func TestSweepExpiresAndDeletes(t *testing.T) {
	m := testManager(t, 1<<31, 1<<31)
	s, err := m.Start("exp1", "lo", "op@lab", "reason", Config{Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	s.WriteFrame(time.Now(), frameOf(60))
	path := s.Path()
	stopped, err := m.StopActive("exp1")
	if err != nil {
		t.Fatal(err)
	}
	_ = stopped
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("capture file missing before expiry: %v", err)
	}
	m.Sweep(time.Now().Add(2 * time.Hour))
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("capture file survives expiry sweep: stat err=%v", err)
	}
	// Pcap header sanity: little-endian magic bytes d4 c3 b2 a1.
	_ = filepath.Base
}

func TestPendingUploadAndMarkUploaded(t *testing.T) {
	m := testManager(t, 1<<31, 1<<31)
	s, err := m.Start("up1", "lo", "op@lab", "upload test", Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.PendingUpload()) != 0 {
		t.Fatal("running session must not be pending upload")
	}
	if _, err := m.StopActive("up1"); err != nil {
		t.Fatal(err)
	}
	pending := m.PendingUpload()
	if len(pending) != 1 || pending[0].ID != "up1" {
		t.Fatalf("pending = %+v", pending)
	}
	path := s.Path()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("capture file missing before upload: %v", err)
	}
	m.MarkUploaded("up1")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("capture file exists after confirmed upload: %v", err)
	}
	if len(m.PendingUpload()) != 0 {
		t.Fatal("uploaded session still pending")
	}
	// A second confirmation is a harmless no-op.
	m.MarkUploaded("up1")
}

func TestPcapHeaderWritten(t *testing.T) {
	m := testManager(t, 1<<31, 1<<31)
	s, err := m.Start("hdr", "lo", "op@lab", "reason", Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	data, err := os.ReadFile(s.Path())
	if err == nil && len(data) == 0 {
		t.Fatal("empty capture file")
	}
	// File may be buffered in the OS but written via Write; read
	// after stop for a deterministic check.
	s.Stop()
	data, err = os.ReadFile(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 24 || data[0] != 0xd4 || data[1] != 0xc3 || data[2] != 0xb2 || data[3] != 0xa1 {
		t.Fatalf("pcap magic = % x", data[:4])
	}
}
