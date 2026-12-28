// Package fim is a user-mode File Integrity Monitor. It uses fsnotify
// (ReadDirectoryChangesW on Windows, inotify on Linux) for change latency and
// keeps a bounded hash baseline for forensic context. It is telemetry, not a
// kernel prevention driver, and the documentation says so explicitly.
package fim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
)

const (
	MaxHashBytes     = 8 * 1024 * 1024
	MaxBaselineFiles = 5000
	MaxBaselineBytes = 64 * 1024 * 1024
	MaxWatchedDirs   = 64
	DefaultDebounce  = 750 * time.Millisecond
)

type Emitter func(event.Event)

type Monitor struct {
	agentID      string
	osName       string
	agentVersion string
	hostname     string
	emit         Emitter
	log          *slog.Logger

	mu           sync.Mutex
	watcher      *fsnotify.Watcher
	recursive    bool
	watches      map[string]bool
	dirs         map[string]bool
	singles      map[string]bool
	baseline     map[string]string
	baselineSize map[string]int64
	lastEventMS  map[string]int64
	running      bool
	cancel       context.CancelFunc
	closed       bool
	loopStopped  bool
	excluded     func(string) bool

	baselineFiles int
	baselineBytes int64
	watcherErrors int
	lastError     string
}

func New(agentID, osName, agentVersion, hostname string, emit Emitter, logger *slog.Logger) (*Monitor, error) {
	if logger == nil {
		logger = slog.Default()
	}
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("FIM watcher: %w", err)
	}
	return &Monitor{
		agentID:      agentID,
		osName:       osName,
		agentVersion: agentVersion,
		hostname:     hostname,
		emit:         emit,
		log:          logger,
		watcher:      watcher,
		watches:      make(map[string]bool),
		dirs:         make(map[string]bool),
		singles:      make(map[string]bool),
		baseline:     make(map[string]string),
		baselineSize: make(map[string]int64),
		lastEventMS:  make(map[string]int64),
	}, nil
}

func (m *Monitor) Available() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.watcher != nil && !m.closed && !m.loopStopped
}

// Errors returns how many watcher errors fsnotify has reported since Start.
// Errors are not silent: a watcher that keeps failing (queue overflow, removed
// root) is visible to the agent instead of leaving only a log line.
func (m *Monitor) Errors() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.watcherErrors
}

// LastError returns the most recent watcher error text, or empty when none
// has been reported.
func (m *Monitor) LastError() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastError
}

func (m *Monitor) Start(ctx context.Context) {
	m.mu.Lock()
	if m.running || m.closed {
		m.mu.Unlock()
		return
	}
	m.running = true
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.mu.Unlock()

	go func() {
		<-runCtx.Done()
		m.Close()
	}()
	go m.loop(runCtx)
}

func (m *Monitor) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.running = false
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	watcher := m.watcher
	m.watcher = nil
	m.watches = make(map[string]bool)
	m.dirs = make(map[string]bool)
	m.singles = make(map[string]bool)
	m.baseline = make(map[string]string)
	m.baselineSize = make(map[string]int64)
	m.lastEventMS = make(map[string]int64)
	m.mu.Unlock()
	if watcher != nil {
		_ = watcher.Close()
	}
}

// SetExclude installs a predicate for paths that must not enter the baseline or
// emit FIM events (honeytoken decoys). It is consulted on every watch apply and
// fsnotify event so later decoy installs are excluded without a restart.
func (m *Monitor) SetExclude(fn func(string) bool) {
	m.mu.Lock()
	m.excluded = fn
	m.mu.Unlock()
}

func (m *Monitor) pathExcluded(path string) bool {
	m.mu.Lock()
	fn := m.excluded
	m.mu.Unlock()
	return fn != nil && fn(path)
}

// Apply replaces the watchlist atomically from the command's point of view.
// Paths that do not exist are reported but do not abort the other watches.
func (m *Monitor) Apply(paths []string, recursive bool) (int, []string, error) {
	m.mu.Lock()
	if m.closed || m.watcher == nil || m.loopStopped {
		m.mu.Unlock()
		return 0, nil, fmt.Errorf("FIM unavailable")
	}
	for path := range m.watches {
		_ = m.watcher.Remove(path)
	}
	m.watches = make(map[string]bool)
	m.dirs = make(map[string]bool)
	m.singles = make(map[string]bool)
	m.baseline = make(map[string]string)
	m.baselineSize = make(map[string]int64)
	m.lastEventMS = make(map[string]int64)
	m.recursive = recursive
	m.baselineFiles = 0
	m.baselineBytes = 0
	watcher := m.watcher
	m.mu.Unlock()

	registered := 0
	missing := make([]string, 0)
	for _, raw := range paths {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		absolute, err := filepath.Abs(raw)
		if err != nil {
			missing = append(missing, raw)
			continue
		}
		if m.pathExcluded(absolute) {
			continue
		}
		info, err := os.Stat(absolute)
		if err != nil {
			missing = append(missing, raw)
			continue
		}
		if info.Mode().IsRegular() {
			m.mu.Lock()
			m.singles[absolute] = true
			m.mu.Unlock()
			if err := watcher.Add(filepath.Dir(absolute)); err == nil {
				m.mu.Lock()
				m.watches[filepath.Dir(absolute)] = true
				m.mu.Unlock()
				registered++
			}
			m.hashBaseline(absolute)
			continue
		}
		if !info.IsDir() {
			missing = append(missing, raw)
			continue
		}
		count, err := m.addTree(absolute, recursive)
		if err != nil {
			m.log.Warn("FIM watch fallito", "path", raw, "error", err)
			continue
		}
		if count > 0 {
			registered++
		}
	}
	return registered, missing, nil
}

func (m *Monitor) addTree(root string, recursive bool) (int, error) {
	m.mu.Lock()
	watcher := m.watcher
	unavailable := m.closed || m.loopStopped || watcher == nil
	m.mu.Unlock()
	if unavailable {
		return 0, fmt.Errorf("FIM unavailable")
	}
	count := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if m.pathExcluded(path) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			m.mu.Lock()
			limit := len(m.watches) >= MaxWatchedDirs
			closed := m.closed
			m.mu.Unlock()
			if limit || closed {
				return filepath.SkipDir
			}
			if addErr := watcher.Add(path); addErr == nil {
				m.mu.Lock()
				if m.closed {
					m.mu.Unlock()
					return filepath.SkipDir
				}
				m.watches[path] = true
				m.dirs[path] = true
				m.mu.Unlock()
				count++
			}
			if !recursive && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type().IsRegular() {
			m.hashBaseline(path)
		}
		return nil
	})
	return count, err
}

func (m *Monitor) hashBaseline(path string) {
	if m.pathExcluded(path) {
		return
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxBaselineBytes {
		return
	}
	m.mu.Lock()
	_, exists := m.baseline[path]
	if m.closed || (!exists && (m.baselineFiles >= MaxBaselineFiles || m.baselineBytes+info.Size() > MaxBaselineBytes)) {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	hash, err := hashFile(path, MaxHashBytes)
	if err != nil {
		return
	}
	finalInfo, err := os.Stat(path)
	if err != nil || !finalInfo.Mode().IsRegular() {
		return
	}
	size := finalInfo.Size()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if oldSize, tracked := m.baselineSize[path]; tracked {
		if m.baselineBytes-oldSize+size > MaxBaselineBytes {
			delete(m.baseline, path)
			delete(m.baselineSize, path)
			m.baselineBytes -= oldSize
			m.baselineFiles--
			return
		}
		m.baselineBytes += size - oldSize
		m.baselineSize[path] = size
		m.baseline[path] = hash
		return
	}
	if m.baselineFiles >= MaxBaselineFiles || m.baselineBytes+size > MaxBaselineBytes {
		return
	}
	m.baselineFiles++
	m.baselineBytes += size
	m.baselineSize[path] = size
	m.baseline[path] = hash
}

func (m *Monitor) loop(ctx context.Context) {
	m.mu.Lock()
	watcher := m.watcher
	m.mu.Unlock()
	if watcher == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case err, ok := <-watcher.Errors:
			if !ok {
				m.markWatcherStopped()
				return
			}
			if err != nil {
				m.mu.Lock()
				m.watcherErrors++
				m.lastError = err.Error()
				m.mu.Unlock()
				m.log.Warn("FIM watcher error", "error", err)
			}
		case change, ok := <-watcher.Events:
			if !ok {
				m.markWatcherStopped()
				return
			}
			m.handle(change)
		}
	}
}

// markWatcherStopped records that the fsnotify loop ended without Close(). A
// watcher whose channels close silently must not leave Available() true while
// no file event can be observed.
func (m *Monitor) markWatcherStopped() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.loopStopped = true
	m.running = false
	if m.lastError == "" {
		m.lastError = "watcher-closed"
	}
}

func (m *Monitor) handle(change fsnotify.Event) {
	path := filepath.Clean(change.Name)
	if m.pathExcluded(path) {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	if len(m.singles) > 0 {
		parent := filepath.Dir(path)
		matched := m.singles[path]
		hasSingleParent := false
		for single := range m.singles {
			if filepath.Dir(single) == parent {
				hasSingleParent = true
				break
			}
		}
		// A parent watched only because of a single-file entry must filter
		// sibling files; a directory that is itself watched must keep emitting
		// its own events even when a single file lives in the same parent.
		if !matched && hasSingleParent && !m.dirs[parent] {
			m.mu.Unlock()
			return
		}
	}
	key := path + ":" + change.Op.String()
	now := time.Now().UnixMilli()
	if last := m.lastEventMS[key]; last > 0 && now-last < DefaultDebounce.Milliseconds() {
		m.mu.Unlock()
		return
	}
	if len(m.lastEventMS) > 20000 {
		m.lastEventMS = make(map[string]int64)
	}
	m.lastEventMS[key] = now
	_, hadPrevious := m.baseline[path]
	addNewDir := change.Has(fsnotify.Create) && m.recursive
	m.mu.Unlock()

	// addTree locks m.mu: it must never run with m.mu already held, otherwise
	// creating a directory under a recursive watch deadlocks the FIM loop and
	// all later file events are lost.
	if addNewDir {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			_, _ = m.addTree(path, true)
		}
	}

	changeName := "modified"
	if change.Has(fsnotify.Create) {
		changeName = "created"
	} else if change.Has(fsnotify.Remove) || change.Has(fsnotify.Rename) {
		changeName = "deleted"
	}

	hash := ""
	fileSize := int64(0)
	if changeName != "deleted" {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			fileSize = info.Size()
			if info.Size() <= MaxHashBytes {
				hash, _ = hashFile(path, MaxHashBytes)
			}
		}
	}
	m.mu.Lock()
	switch {
	case changeName == "deleted":
		if oldSize, tracked := m.baselineSize[path]; tracked {
			m.baselineBytes -= oldSize
			m.baselineFiles--
			delete(m.baselineSize, path)
		}
		delete(m.baseline, path)
	case hash != "":
		if oldSize, tracked := m.baselineSize[path]; tracked {
			if m.baselineBytes-oldSize+fileSize <= MaxBaselineBytes {
				m.baselineBytes += fileSize - oldSize
				m.baselineSize[path] = fileSize
				m.baseline[path] = hash
			} else {
				m.baselineBytes -= oldSize
				m.baselineFiles--
				delete(m.baselineSize, path)
				delete(m.baseline, path)
			}
		} else if m.baselineFiles < MaxBaselineFiles && m.baselineBytes+fileSize <= MaxBaselineBytes {
			m.baseline[path] = hash
			m.baselineSize[path] = fileSize
			m.baselineFiles++
			m.baselineBytes += fileSize
		}
	}
	m.mu.Unlock()
	isNew := !hadPrevious && changeName != "deleted"
	detail := fmt.Sprintf("[FIM] %s%s: %s", changeName, map[bool]string{true: " new", false: ""}[isNew], path)

	agentID, hostname, osName, version, emit := m.agentID, m.hostname, m.osName, m.agentVersion, m.emit
	if emit == nil {
		return
	}
	ev := event.Event{
		AgentID:       agentID,
		Timestamp:     time.Now().UTC(),
		EventType:     "FILE_MODIFIED",
		Hostname:      hostname,
		OS:            osName,
		AgentVersion:  version,
		ProcessName:   filepath.Base(path),
		ProcessPath:   "FILE",
		FileHash:      hash,
		CommandLine:   detail,
		SchemaVersion: event.SchemaVersion,
	}
	if id, err := event.NewID(); err == nil {
		ev.EventID = id
	}
	emit(ev)
}

func hashFile(path string, limit int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.CopyN(hash, file, limit+1); err != nil && err != io.EOF {
		return "", err
	}
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() > limit {
		return "", fmt.Errorf("file oltre limite hash")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// WatchInfo is used by the agent's capability report without exposing paths.
func (m *Monitor) WatchInfo() (int, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.watches), m.recursive
}
