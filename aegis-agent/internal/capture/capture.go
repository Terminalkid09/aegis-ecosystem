// Package capture implements the device half of bounded packet
// capture sessions (WS-R R5): a session exists only inside explicit
// caps, writes one pcap file in the spool area, and is deleted at
// retention expiry. This package never inspects content; frames are
// stored as received and the file is the operator's review artifact.
package capture

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Design caps (R0 §6). A sender may ask for less; asking for more is
// clamped to these maxima at the device, regardless of the wire value.
const (
	MaxDuration      = 300 * time.Second
	MaxBytes         = 64 << 20
	MaxPackets       = 100000
	DefaultRetention = 7 * 24 * time.Hour
	WatermarkPct     = 85
	MinFreeFloor     = 128 << 20
)

// Default caps when the sender omits a field.
const (
	DefaultDuration = 60 * time.Second
	DefaultBytes    = 16 << 20
	DefaultPackets  = 20000
)

// State of a capture session.
type State string

const (
	StateProposed  State = "proposed"
	StateRunning   State = "running"
	StateCompleted State = "completed"
	StateExpired   State = "expired"
)

// Config is one session's caps after clamping.
type Config struct {
	Duration   time.Duration
	MaxBytes   int64
	MaxPackets int
	Retention  time.Duration
}

// ClampConfig applies defaults and design maxima.
func ClampConfig(cfg Config) Config {
	if cfg.Duration <= 0 {
		cfg.Duration = DefaultDuration
	}
	if cfg.Duration > MaxDuration {
		cfg.Duration = MaxDuration
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultBytes
	}
	if cfg.MaxBytes > MaxBytes {
		cfg.MaxBytes = MaxBytes
	}
	if cfg.MaxPackets <= 0 {
		cfg.MaxPackets = DefaultPackets
	}
	if cfg.MaxPackets > MaxPackets {
		cfg.MaxPackets = MaxPackets
	}
	if cfg.Retention <= 0 {
		cfg.Retention = DefaultRetention
	}
	if cfg.Retention > 30*24*time.Hour {
		cfg.Retention = 30 * 24 * time.Hour
	}
	return cfg
}

// Session is one bounded capture. Frame timestamps drive the
// duration cap so tests and taps share one rule.
type Session struct {
	ID        string
	Iface     string
	Actor     string
	Reason    string
	StartedAt time.Time
	EndsAt    time.Time
	Cfg       Config

	mu           sync.Mutex
	state        State
	packets      int
	bytesWritten int64
	capHit       string
	path         string
	file         *os.File
	completedAt  time.Time
}

func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *Session) Packets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.packets
}

func (s *Session) BytesWritten() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytesWritten
}

func (s *Session) CapHit() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.capHit
}

func (s *Session) Path() string { return s.path }

// WriteFrame appends one frame, enforcing caps in order: duration,
// packets, bytes. It returns false once the session has left the
// running state (cap reached or stopped), so tap loops exit.
func (s *Session) WriteFrame(ts time.Time, frame []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != StateRunning {
		return false
	}
	if ts.After(s.EndsAt) {
		s.finishLocked("duration", ts)
		return false
	}
	if s.packets >= s.Cfg.MaxPackets {
		s.finishLocked("packets", ts)
		return false
	}
	recordLen := int64(16 + len(frame))
	if s.bytesWritten+recordLen > s.Cfg.MaxBytes {
		s.finishLocked("bytes", ts)
		return false
	}
	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(frame)))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(frame)))
	if _, err := s.file.Write(hdr[:]); err != nil {
		s.finishLocked("io_error", ts)
		return false
	}
	if _, err := s.file.Write(frame); err != nil {
		s.finishLocked("io_error", ts)
		return false
	}
	s.packets++
	s.bytesWritten += recordLen
	return true
}

// Stop ends the session by operator request (idempotent).
func (s *Session) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == StateRunning {
		s.finishLocked("stopped", time.Now())
	}
}

func (s *Session) finishLocked(reason string, now time.Time) {
	s.capHit = reason
	s.state = StateCompleted
	s.completedAt = now
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
}

// Manager owns the single active session and finished-session
// retention. One running capture per device (busy refusal).
type Manager struct {
	dir       string
	freeSpace func(path string) (free, total uint64, err error)

	mu       sync.Mutex
	active   *Session
	finished map[string]*Session
}

// NewManager creates the capture directory (0700) and resolves the
// platform free-space probe.
func NewManager(dir string) (*Manager, error) {
	if dir == "" {
		dir = "capture"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("capture dir: %w", err)
	}
	return &Manager{dir: dir, freeSpace: platformFreeSpace, finished: make(map[string]*Session)}, nil
}

// Start opens a session after identity, watermark and busy checks.
// Actor and reason are mandatory: an unattributed capture does not
// start.
func (m *Manager) Start(id, iface, actor, reason string, cfg Config) (*Session, error) {
	if id == "" || actor == "" || reason == "" {
		return nil, fmt.Errorf("capture session requires id, actor and reason")
	}
	cfg = ClampConfig(cfg)
	free, total, err := m.freeSpace(m.dir)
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
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil && m.active.State() == StateRunning {
		return nil, fmt.Errorf("capture busy: session %s running", m.active.ID)
	}
	clean := filepath.Base(id)
	path := filepath.Join(m.dir, clean+".pcap")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("capture file: %w", err)
	}
	now := time.Now()
	s := &Session{
		ID: clean, Iface: iface, Actor: actor, Reason: reason,
		StartedAt: now, EndsAt: now.Add(cfg.Duration), Cfg: cfg,
		state: StateRunning, path: path, file: f,
	}
	if err := writePcapHeader(f); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("capture header: %w", err)
	}
	s.bytesWritten = 24
	m.active = s
	return s, nil
}

// StopActive ends the active session when its id matches.
func (m *Manager) StopActive(id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil || m.active.ID != filepath.Base(id) {
		return nil, fmt.Errorf("no active capture session %q", id)
	}
	s := m.active
	s.Stop()
	m.finished[s.ID] = s
	m.active = nil
	return s, nil
}

// Tick enforces the duration cap by wall clock and moves finished
// sessions into retention tracking.
func (m *Manager) Tick(now time.Time) {
	m.mu.Lock()
	active := m.active
	m.mu.Unlock()
	if active != nil && active.State() == StateRunning {
		active.mu.Lock()
		if now.After(active.EndsAt) {
			active.finishLocked("duration", now)
		}
		active.mu.Unlock()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil && m.active.State() == StateCompleted {
		m.finished[m.active.ID] = m.active
		m.active = nil
	}
}

// Sweep deletes completed captures past their retention and expires
// their sessions. A capture that was never collected still disappears.
func (m *Manager) Sweep(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.finished {
		s.mu.Lock()
		expired := s.state == StateCompleted && now.After(s.completedAt.Add(s.Cfg.Retention))
		path := s.path
		if expired {
			s.state = StateExpired
		}
		s.mu.Unlock()
		if expired {
			_ = os.Remove(path)
			delete(m.finished, id)
		}
	}
}

// PendingUpload returns completed sessions whose pcap still waits for a
// confirmed upload to the Brain. The caller owns ordering; IDs make it stable.
func (m *Manager) PendingUpload() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Session, 0, len(m.finished))
	for _, s := range m.finished {
		if s.State() == StateCompleted {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// MarkUploaded removes a finished capture after the Brain confirmed the upload
// and deletes the local copy so spool space is freed.
func (m *Manager) MarkUploaded(id string) {
	clean := filepath.Base(id)
	m.mu.Lock()
	s := m.finished[clean]
	delete(m.finished, clean)
	m.mu.Unlock()
	if s == nil {
		return
	}
	if path := s.Path(); path != "" {
		_ = os.Remove(path)
	}
}

// Active returns the running session or nil.
func (m *Manager) Active() *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil && m.active.State() == StateRunning {
		return m.active
	}
	return nil
}

func writePcapHeader(f *os.File) error {
	// Little-endian global header: magic 0xa1b2c3d4, version 2.4,
	// snaplen 262144, LINKTYPE_ETHERNET (1).
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 262144)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	_, err := f.Write(hdr[:])
	return err
}
