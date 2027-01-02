package capture

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ringFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names
}

func frameBytes(n int) []byte {
	frame := make([]byte, n)
	for i := range frame {
		frame[i] = byte(i)
	}
	return frame
}

func TestClampRingConfigBoundsAndDefaults(t *testing.T) {
	cfg := ClampRingConfig(RingConfig{})
	if cfg.SegmentDuration != DefaultRingSegmentDuration || cfg.SegmentBytes != DefaultRingSegmentBytes ||
		cfg.SegmentPackets != DefaultRingSegmentPackets || cfg.MaxBytes != DefaultRingMaxBytes ||
		cfg.KeepSegments != DefaultRingKeepSegments {
		t.Fatalf("defaults = %+v", cfg)
	}
	cfg = ClampRingConfig(RingConfig{
		SegmentDuration: 24 * time.Hour, SegmentBytes: 1 << 40, SegmentPackets: 1 << 30,
		MaxBytes: 1 << 40, KeepSegments: 1000,
	})
	if cfg.SegmentDuration != MaxDuration || cfg.SegmentBytes != MaxBytes ||
		cfg.SegmentPackets != MaxPackets || cfg.MaxBytes != MaxRingTotalBytes ||
		cfg.KeepSegments != MaxRingKeepSegments {
		t.Fatalf("clamped = %+v", cfg)
	}
	cfg = ClampRingConfig(RingConfig{SegmentBytes: 1 << 20, MaxBytes: 512 << 10, KeepSegments: 2})
	if cfg.MaxBytes != cfg.SegmentBytes {
		t.Fatalf("max below segment = %+v", cfg)
	}
}

func TestRingRotatesByDurationBytesAndPackets(t *testing.T) {
	dir := t.TempDir()
	cfg := ClampRingConfig(RingConfig{
		SegmentDuration: 2 * time.Second, SegmentBytes: 200, SegmentPackets: 10,
		MaxBytes: 10000, KeepSegments: 10,
	})
	ring, err := NewRing(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1700000000, 0)
	frame := frameBytes(60) // 76 bytes per record
	if !ring.WriteFrame(t0, frame) || !ring.WriteFrame(t0.Add(500*time.Millisecond), frame) {
		t.Fatal("initial frames rejected")
	}
	if st := ring.Stats(); st.Segments != 1 || st.Packets != 2 {
		t.Fatalf("stats after two frames = %+v", st)
	}
	// Duration rotation on the next write: old segment kept, new one opens.
	if !ring.WriteFrame(t0.Add(2*time.Second), frame) {
		t.Fatal("rotation frame rejected")
	}
	if st := ring.Stats(); st.Segments != 2 || st.Packets != 3 {
		t.Fatalf("stats after duration rotation = %+v", st)
	}
	// Byte cap (200 bytes = header 24 + 2*76 = 176; third record 252 > 200).
	if !ring.WriteFrame(t0.Add(2500*time.Millisecond), frame) {
		t.Fatal("second frame in segment rejected")
	}
	if st := ring.Stats(); st.Segments != 2 || st.Packets != 4 {
		t.Fatalf("stats before byte rotation = %+v", st)
	}
	if !ring.WriteFrame(t0.Add(2600*time.Millisecond), frame) {
		t.Fatal("byte rotation frame rejected")
	}
	if st := ring.Stats(); st.Segments != 3 || st.Packets != 5 {
		t.Fatalf("stats after byte rotation = %+v", st)
	}
	// Packet cap rotation.
	small := frameBytes(4) // 20 bytes
	for i := 0; i < 10; i++ {
		if !ring.WriteFrame(t0.Add(3*time.Second), small) {
			t.Fatalf("small frame %d rejected", i)
		}
	}
	if st := ring.Stats(); st.Segments != 4 || st.Packets != 15 {
		t.Fatalf("stats after packet rotation = %+v", st)
	}
	ring.Close()
	names := ringFiles(t, dir)
	if len(names) == 0 {
		t.Fatal("no ring files written")
	}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(data) < 24 || data[0] != 0xd4 || data[1] != 0xc3 || data[2] != 0xb2 || data[3] != 0xa1 {
			t.Fatalf("%s bad pcap header: % x", name, data[:min(4, len(data))])
		}
	}
	if st := ring.Stats(); st.State != RingStateStopped || st.Reason != "shutdown" {
		t.Fatalf("stopped stats = %+v", st)
	}
	if ring.WriteFrame(t0.Add(4*time.Second), frame) {
		t.Fatal("stopped ring accepted a frame")
	}
}

func TestRingEnforcesTotalBytesAndKeepSegments(t *testing.T) {
	dir := t.TempDir()
	cfg := ClampRingConfig(RingConfig{
		SegmentDuration: time.Minute, SegmentBytes: 100, SegmentPackets: 100,
		MaxBytes: 160, KeepSegments: 2,
	})
	ring, err := NewRing(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1700000000, 0)
	frame := frameBytes(30) // 46 bytes record
	for i := 0; i < 20; i++ {
		if !ring.WriteFrame(t0.Add(time.Duration(i)*time.Second), frame) {
			t.Fatalf("frame %d rejected", i)
		}
		st := ring.Stats()
		if st.Segments > 2 {
			t.Fatalf("segments = %d, want <= 2", st.Segments)
		}
		if st.Bytes > 160 {
			t.Fatalf("bytes = %d, want <= 160", st.Bytes)
		}
	}
	ring.Close()
	names := ringFiles(t, dir)
	if len(names) > 2 {
		t.Fatalf("files on disk = %d, want <= 2: %v", len(names), names)
	}
	if st := ring.Stats(); st.Bytes > 160 || st.Segments > 2 {
		t.Fatalf("final stats = %+v", st)
	}
}

func TestRingTickClosesIdleSegmentAndStorageGuard(t *testing.T) {
	dir := t.TempDir()
	ring, err := NewRing(dir, RingConfig{
		SegmentDuration: time.Second, SegmentBytes: 2000, SegmentPackets: 100,
		MaxBytes: 4000, KeepSegments: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1700000000, 0)
	ring.WriteFrame(t0, frameBytes(20))
	ring.Tick(t0.Add(500 * time.Millisecond))
	if st := ring.Stats(); st.Segments != 1 || st.Bytes <= 24 {
		t.Fatalf("segment closed before duration: %+v", st)
	}
	ring.Tick(t0.Add(time.Second))
	if st := ring.Stats(); st.Segments != 1 || st.Bytes != 60 {
		t.Fatalf("idle segment not closed: %+v", st)
	}
	ring.Close()

	blockedDir := t.TempDir()
	_, err = newRing(blockedDir, RingConfig{}, func(string) (uint64, uint64, error) {
		return 1 << 20, 1 << 30, nil
	})
	if err == nil {
		t.Fatal("ring started below storage free floor")
	}
	if files := ringFiles(t, blockedDir); len(files) != 0 {
		t.Fatalf("refused ring left files: %v", files)
	}
}

func TestRingReadLatestSegmentPrefersFinishedAndKeepsFile(t *testing.T) {
	dir := t.TempDir()
	ring, err := NewRing(dir, RingConfig{
		SegmentDuration: time.Second, SegmentBytes: 2000, SegmentPackets: 100,
		MaxBytes: 4000, KeepSegments: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()
	t0 := time.Unix(1700000000, 0)
	if !ring.WriteFrame(t0, frameBytes(20)) {
		t.Fatal("first frame not written")
	}
	seg, data, err := ring.ReadLatestSegment(1024)
	if err != nil {
		t.Fatalf("read active segment: %v", err)
	}
	if seg.Bytes != int64(len(data)) || len(data) != 24+16+20 {
		t.Fatalf("active segment = %+v len=%d", seg, len(data))
	}
	if binary.LittleEndian.Uint32(data[:4]) != 0xa1b2c3d4 {
		t.Fatalf("bad pcap magic: %x", data[:4])
	}
	if !ring.WriteFrame(t0.Add(2*time.Second), frameBytes(30)) {
		t.Fatal("second frame not written")
	}
	before := ring.Stats()
	finished, data, err := ring.ReadLatestSegment(4096)
	if err != nil {
		t.Fatalf("read finished segment: %v", err)
	}
	if finished.Name != "ring-20231114T221320.000000000Z-000001.pcap" || seg.Name != "ring-20231114T221320.000000000Z-000001.pcap" {
		t.Fatalf("selected segment = %q, want finished first segment (active was %q)", finished.Name, seg.Name)
	}
	if int64(len(data)) != 24+16+20 {
		t.Fatalf("finished segment bytes = %d", len(data))
	}
	if _, err := os.Stat(filepath.Join(dir, finished.Name)); err != nil {
		t.Fatalf("ring file removed after read: %v", err)
	}
	if after := ring.Stats(); after.Bytes != before.Bytes || after.Segments != before.Segments {
		t.Fatalf("ring stats changed after read: before=%+v after=%+v", before, after)
	}
	if _, _, err := ring.ReadLatestSegment(25); err == nil || !strings.Contains(err.Error(), "exceeds max_bytes") {
		t.Fatalf("oversized segment error = %v", err)
	}
	ring.Close()
	if closedSeg, _, err := ring.ReadLatestSegment(4096); err != nil || closedSeg.Name != "ring-20231114T221322.000000000Z-000002.pcap" {
		t.Fatalf("closed ring latest = %+v err=%v", closedSeg, err)
	}
}

func TestRingReadLatestSegmentEmptyRing(t *testing.T) {
	ring, err := NewRing(t.TempDir(), RingConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()
	if _, _, err := ring.ReadLatestSegment(1024); !errors.Is(err, ErrNoRingSegment) {
		t.Fatalf("empty ring error = %v, want ErrNoRingSegment", err)
	}
}

func TestRingCleansStaleManagedFilesOnStart(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "ring-old-000001.pcap")
	keep := filepath.Join(dir, "operator-notes.txt")
	if err := os.WriteFile(stale, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := NewRing(dir, RingConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ring.Close()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale ring file survived start: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("unmanaged file was removed: %v", err)
	}
}
