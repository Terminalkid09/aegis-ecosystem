package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Continuous capture defaults. The rolling buffer is opt-in (configuration
// stays off by default) and always bounded by segment and total caps.
const (
	DefaultRingSegmentDuration = 60 * time.Second
	DefaultRingSegmentBytes    = 16 << 20
	DefaultRingSegmentPackets  = 20000
	DefaultRingMaxBytes        = 128 << 20
	DefaultRingKeepSegments    = 8

	MaxRingTotalBytes   = 1 << 30
	MaxRingKeepSegments = 64
)

const (
	RingStateRunning = "running"
	RingStateStopped = "stopped"
	RingStateError   = "error"
)

// RingConfig controls the continuous pcap ring. Defaults and hard maxima are
// applied by ClampRingConfig; the directory is always bounded by MaxBytes and
// KeepSegments (including the active segment).
type RingConfig struct {
	Iface           string
	SegmentDuration time.Duration
	SegmentBytes    int64
	SegmentPackets  int
	MaxBytes        int64
	KeepSegments    int
}

// ClampRingConfig applies safe defaults and hard limits. Segment caps never
// exceed the on-demand capture maxima; MaxBytes is at least one segment.
func ClampRingConfig(cfg RingConfig) RingConfig {
	if cfg.SegmentDuration <= 0 {
		cfg.SegmentDuration = DefaultRingSegmentDuration
	}
	if cfg.SegmentDuration > MaxDuration {
		cfg.SegmentDuration = MaxDuration
	}
	if cfg.SegmentBytes <= 0 {
		cfg.SegmentBytes = DefaultRingSegmentBytes
	}
	if cfg.SegmentBytes > MaxBytes {
		cfg.SegmentBytes = MaxBytes
	}
	if cfg.SegmentPackets <= 0 {
		cfg.SegmentPackets = DefaultRingSegmentPackets
	}
	if cfg.SegmentPackets > MaxPackets {
		cfg.SegmentPackets = MaxPackets
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultRingMaxBytes
	}
	if cfg.MaxBytes < cfg.SegmentBytes {
		cfg.MaxBytes = cfg.SegmentBytes
	}
	if cfg.MaxBytes > MaxRingTotalBytes {
		cfg.MaxBytes = MaxRingTotalBytes
	}
	if cfg.KeepSegments <= 0 {
		cfg.KeepSegments = DefaultRingKeepSegments
	}
	if cfg.KeepSegments > MaxRingKeepSegments {
		cfg.KeepSegments = MaxRingKeepSegments
	}
	if cfg.MaxBytes < int64(cfg.KeepSegments)*24 {
		cfg.KeepSegments = int(cfg.MaxBytes / 24)
		if cfg.KeepSegments < 1 {
			cfg.KeepSegments = 1
		}
	}
	return cfg
}

type ringSegment struct {
	id        string
	path      string
	startedAt time.Time
	endedAt   time.Time
	bytes     int64
	packets   int
}

// RingStats is the bounded state exposed to the agent heartbeat.
type RingStats struct {
	State    string
	Reason   string
	Dir      string
	Iface    string
	Segments int
	Bytes    int64
	Packets  int
	Dropped  int64
}

// Ring is a continuous, bounded pcap ring buffer. Frames are stored as raw
// pcaps for local forensic retrieval; nothing is decoded, decrypted or uploaded
// automatically. Rotation and deletion keep both segment count and bytes under
// the configured caps, including the active segment.
type Ring struct {
	dir       string
	cfg       RingConfig
	freeSpace func(string) (uint64, uint64, error)

	mu            sync.Mutex
	state         string
	reason        string
	seq           uint64
	current       *ringSegment
	curFile       *os.File
	finished      []ringSegment
	finishedBytes int64
	totalPackets  int
	dropped       int64
}

// NewRing prepares the continuous capture directory. Previous managed
// ring-*.pcap files are removed so restarts cannot accumulate unbounded stale
// segments. It refuses to start at the storage watermark or below the free
// floor, matching the on-demand capture safety checks.
func NewRing(dir string, cfg RingConfig) (*Ring, error) {
	return newRing(dir, cfg, platformFreeSpace)
}

func newRing(dir string, cfg RingConfig, freeSpace func(string) (uint64, uint64, error)) (*Ring, error) {
	if strings.TrimSpace(dir) == "" {
		dir = "continuous"
	}
	cfg = ClampRingConfig(cfg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("continuous capture dir: %w", err)
	}
	free, total, err := freeSpace(dir)
	if err == nil && total > 0 {
		usedPct := float64(total-free) / float64(total) * 100
		need := uint64(2 * cfg.MaxBytes)
		if need < MinFreeFloor {
			need = MinFreeFloor
		}
		if usedPct >= WatermarkPct || free < need {
			return nil, fmt.Errorf("storage watermark: used=%.0f%% free=%d total=%d need=%d", usedPct, free, total, need)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("continuous capture dir: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "ring-") || !strings.HasSuffix(name, ".pcap") {
			continue
		}
		_ = os.Remove(filepath.Join(dir, name))
	}
	return &Ring{
		dir: dir, cfg: cfg, freeSpace: freeSpace,
		state: RingStateRunning,
	}, nil
}

// ErrNoRingSegment means the ring has no uploadable pcap segment yet.
var ErrNoRingSegment = errors.New("continuous capture ring has no segment")

// RingSegment describes one bounded segment selected for on-demand upload.
type RingSegment struct {
	Name  string
	Bytes int64
}

// ReadLatestSegment selects the newest finished segment with a regular file on
// disk, or the active segment when no finished segment is available. The ring
// mutex is held through the read so a frame write cannot leave a partial record
// in the uploaded copy. It never removes or renames the local segment and
// rejects a segment larger than maxBytes.
func (r *Ring) ReadLatestSegment(maxBytes int64) (RingSegment, []byte, error) {
	if maxBytes <= 0 {
		return RingSegment{}, nil, fmt.Errorf("ring upload requires a positive max_bytes")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var selected *ringSegment
	for i := len(r.finished) - 1; i >= 0; i-- {
		candidate := r.finished[i]
		info, err := os.Lstat(candidate.path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		candidate.bytes = info.Size()
		selected = &candidate
		break
	}
	if selected == nil && r.current != nil {
		candidate := *r.current
		info, err := os.Lstat(candidate.path)
		if err == nil && info.Mode().IsRegular() {
			candidate.bytes = info.Size()
			selected = &candidate
		}
	}
	if selected == nil {
		return RingSegment{}, nil, ErrNoRingSegment
	}
	name := filepath.Base(selected.path)
	if selected.bytes <= 24 {
		return RingSegment{}, nil, fmt.Errorf("ring segment %s is empty", name)
	}
	if selected.bytes > maxBytes {
		return RingSegment{}, nil, fmt.Errorf("ring segment %s (%d bytes) exceeds max_bytes %d", name, selected.bytes, maxBytes)
	}
	data, err := os.ReadFile(selected.path)
	if err != nil {
		return RingSegment{}, nil, fmt.Errorf("read ring segment %s: %w", name, err)
	}
	if int64(len(data)) > maxBytes {
		return RingSegment{}, nil, fmt.Errorf("ring segment %s exceeds max_bytes %d", name, maxBytes)
	}
	if len(data) <= 24 {
		return RingSegment{}, nil, fmt.Errorf("ring segment %s is empty", name)
	}
	magic := binary.LittleEndian.Uint32(data[:4])
	if magic != 0xa1b2c3d4 && magic != 0xd4c3b2a1 && magic != 0xa1b23c4d && magic != 0x4d3cb2a1 {
		return RingSegment{}, nil, fmt.Errorf("ring segment %s is not a pcap file", name)
	}
	return RingSegment{Name: name, Bytes: int64(len(data))}, data, nil
}

// Iface returns the configured capture interface (empty means the tap default).
func (r *Ring) Iface() string { return r.cfg.Iface }

// Config returns the clamped ring configuration.
func (r *Ring) Config() RingConfig { return r.cfg }

// Stats returns a consistent snapshot of the ring state.
func (r *Ring) Stats() RingStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := RingStats{
		State: r.state, Reason: r.reason, Dir: r.dir, Iface: r.cfg.Iface,
		Segments: len(r.finished), Bytes: r.finishedBytes,
		Packets: r.totalPackets, Dropped: r.dropped,
	}
	if r.current != nil {
		st.Segments++
		st.Bytes += r.current.bytes
	}
	return st
}

// WriteFrame appends one frame to the active segment, rotating first when the
// current segment reached its duration, packet or byte cap. It returns false
// only when the ring can no longer accept frames (stopped or error).
func (r *Ring) WriteFrame(ts time.Time, frame []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != RingStateRunning {
		return false
	}
	recordLen := int64(16 + len(frame))
	if len(frame) == 0 || recordLen > r.cfg.SegmentBytes {
		r.dropped++
		return true
	}
	if r.current != nil {
		seg := r.current
		if ts.Sub(seg.startedAt) >= r.cfg.SegmentDuration ||
			seg.packets >= r.cfg.SegmentPackets ||
			seg.bytes+recordLen > r.cfg.SegmentBytes {
			r.finishCurrentLocked(ts)
		}
	}
	if r.current == nil {
		if err := r.openCurrentLocked(ts); err != nil {
			r.failLocked("io_error")
			return false
		}
		if r.current == nil {
			return false
		}
	}
	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(frame)))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(frame)))
	if _, err := r.curFile.Write(hdr[:]); err != nil {
		r.failLocked("io_error")
		return false
	}
	if _, err := r.curFile.Write(frame); err != nil {
		r.failLocked("io_error")
		return false
	}
	r.current.packets++
	r.current.bytes += recordLen
	r.totalPackets++
	return true
}

// Tick closes the active segment when its wall-clock duration elapsed, even if
// no later frame arrives to trigger rotation on write.
func (r *Ring) Tick(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != RingStateRunning || r.current == nil {
		return
	}
	if now.Sub(r.current.startedAt) >= r.cfg.SegmentDuration {
		r.finishCurrentLocked(now)
	}
}

// Stop ends continuous capture and keeps the bounded finished ring files for
// local forensic review. It is idempotent.
func (r *Ring) Stop(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != RingStateRunning {
		return
	}
	if reason == "" {
		reason = "stopped"
	}
	if r.current != nil {
		r.finishCurrentLocked(time.Now())
	}
	r.state = RingStateStopped
	r.reason = reason
}

// Close is Stop with a shutdown reason.
func (r *Ring) Close() { r.Stop("shutdown") }

func (r *Ring) openCurrentLocked(ts time.Time) error {
	r.seq++
	id := fmt.Sprintf("ring-%s-%06d", ts.UTC().Format("20060102T150405.000000000")+"Z", r.seq)
	path := filepath.Join(r.dir, id+".pcap")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := writePcapHeader(f); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	r.current = &ringSegment{id: id, path: path, startedAt: ts, bytes: 24}
	r.curFile = f
	r.pruneLocked()
	return nil
}

func (r *Ring) finishCurrentLocked(now time.Time) {
	if r.current == nil {
		return
	}
	if r.curFile != nil {
		_ = r.curFile.Close()
		r.curFile = nil
	}
	r.current.endedAt = now
	r.finished = append(r.finished, *r.current)
	r.finishedBytes += r.current.bytes
	r.current = nil
	r.pruneLocked()
}

func (r *Ring) pruneLocked() {
	for {
		active := len(r.finished)
		if r.current != nil {
			active++
		}
		activeBytes := r.finishedBytes
		if r.current != nil {
			activeBytes += r.current.bytes
		}
		if active <= r.cfg.KeepSegments && activeBytes <= r.cfg.MaxBytes {
			return
		}
		if len(r.finished) == 0 {
			return
		}
		old := r.finished[0]
		r.finished = r.finished[1:]
		r.finishedBytes -= old.bytes
		_ = os.Remove(old.path)
	}
}

// Fail stops the ring with an explicit error reason (for example the packet
// tap could not start). It is safe to call before any frame was written.
func (r *Ring) Fail(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != RingStateRunning {
		return
	}
	if reason == "" {
		reason = "error"
	}
	if r.curFile != nil {
		_ = r.curFile.Close()
		r.curFile = nil
	}
	if r.current != nil {
		_ = os.Remove(r.current.path)
		r.current = nil
	}
	r.state = RingStateError
	r.reason = reason
}

func (r *Ring) failLocked(reason string) {
	r.dropped++
	if r.curFile != nil {
		_ = r.curFile.Close()
		r.curFile = nil
	}
	if r.current != nil {
		_ = os.Remove(r.current.path)
		r.current = nil
	}
	r.state = RingStateError
	r.reason = reason
}
