// Package honeytoken implements WS-H decoy files on the enrolled host.
//
// The Brain owns the registry and sends DECOY_INSTALL / DECOY_REMOVE /
// DECOY_INVENTORY commands. The agent writes plain-text decoy files, never
// overwrites a non-decoy file, and watches reads with the OS mechanism it
// reports in capabilities["honeytoken"]: open-inotify on Linux, audit-4663 on
// Windows, none when unavailable. Ownership is verified by the manifest hash
// (defense content carries no visible marker) or by the legacy canary marker.
package honeytoken

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	MaxContentBytes = 64 * 1024
	maxReadBytes    = 128 * 1024
	suppressWindow  = 250 * time.Millisecond
)

// File is one decoy entry sent by the Brain (C5 DECOY_* command payload).
type File struct {
	CanaryID string `json:"canary_id"`
	Path     string `json:"path"`
	Kind     string `json:"kind,omitempty"`
	Content  string `json:"content,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

// EntryResult is one inventory/install/remove outcome. Present and SHA256 are
// reported to the Brain so lost/modified files become state=lost.
type EntryResult struct {
	CanaryID string `json:"canary_id"`
	Path     string `json:"path"`
	State    string `json:"state,omitempty"`
	Present  bool   `json:"present"`
	SHA256   string `json:"sha256,omitempty"`
	Error    string `json:"error,omitempty"`
}

// AccessEvent is emitted once per observed read of a decoy file.
type AccessEvent struct {
	CanaryID        string
	DecoyPath       string
	AccessMechanism string
	AccessProcess   string
}

// noneDetector is the honest "none" fallback for every platform.
type noneDetector struct{}

func (d *noneDetector) Mechanism() string                  { return "none" }
func (d *noneDetector) Update(files map[string]File) error { return nil }
func (d *noneDetector) Close()                             {}

type detector interface {
	Mechanism() string
	Update(files map[string]File) error
	Close()
}

// Manager owns the installed decoy files and the platform read detector.
type Manager struct {
	mu         sync.Mutex
	agentID    string
	home       string
	stateDir   string
	files      map[string]File // canary_id -> expanded File
	suppressed map[string]time.Time
	det        detector
	emit       func(AccessEvent)
	log        *slog.Logger
}

func NewManager(agentID, home string, emit func(AccessEvent), log *slog.Logger) *Manager {
	stateDir := ""
	if strings.TrimSpace(home) != "" {
		stateDir = filepath.Join(home, ".aegis")
	}
	return NewManagerWithState(agentID, home, stateDir, emit, log)
}

// NewManagerWithState is the agent-facing constructor: the manifest lives in
// the identity directory, not in a user-visible folder.
func NewManagerWithState(agentID, home, stateDir string, emit func(AccessEvent), log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	if strings.TrimSpace(home) == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	if strings.TrimSpace(stateDir) == "" {
		stateDir = filepath.Join(home, ".aegis")
	}
	m := &Manager{
		agentID:    agentID,
		home:       home,
		stateDir:   stateDir,
		files:      map[string]File{},
		suppressed: map[string]time.Time{},
		emit:       emit,
		log:        log,
	}
	m.det = newDetector(m, log)
	if manifest, err := readManifest(stateDir); err == nil {
		for _, entry := range manifest.Files {
			if strings.TrimSpace(entry.CanaryID) == "" || strings.TrimSpace(entry.Path) == "" {
				continue
			}
			m.files[entry.CanaryID] = File{
				CanaryID: entry.CanaryID,
				Path:     filepath.Clean(entry.Path),
				Kind:     entry.Kind,
				SHA256:   entry.SHA256,
			}
		}
		if len(m.files) > 0 {
			m.refreshDetector()
		}
	}
	return m
}

// IsDecoyPath reports whether path is an installed decoy file; FIM and the
// indexer consult it so bait content does not become telemetry noise.
func (m *Manager) IsDecoyPath(path string) bool {
	if m == nil {
		return false
	}
	clean := filepath.Clean(path)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.files {
		if samePath(filepath.Clean(f.Path), clean) {
			return true
		}
	}
	return false
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// Mechanism is the capability value reported in the heartbeat.
func (m *Manager) Mechanism() string {
	if m == nil || m.det == nil {
		return "none"
	}
	return m.det.Mechanism()
}

func (m *Manager) Close() {
	if m != nil && m.det != nil {
		m.det.Close()
	}
}

func (m *Manager) allowedRoots() []string {
	names := []string{"Desktop", "Documents", "Downloads", "OneDrive", filepath.Join(".aws"), filepath.Join(".ssh")}
	roots := make([]string, 0, len(names))
	for _, name := range names {
		roots = append(roots, filepath.Join(m.home, name))
	}
	return roots
}

func (m *Manager) expandPath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty path")
	}
	home := m.home
	lower := strings.ToLower(raw)
	switch {
	case lower == "%userprofile%":
		raw = home
	case strings.HasPrefix(lower, "%userprofile%\\"), strings.HasPrefix(lower, "%userprofile%/"):
		raw = filepath.Join(home, raw[len("%USERPROFILE%")+1:])
	case raw == "~":
		raw = home
	case strings.HasPrefix(raw, "~/"):
		raw = filepath.Join(home, raw[2:])
	case strings.HasPrefix(raw, "~\\"):
		raw = filepath.Join(home, raw[2:])
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("path is not absolute: %s", raw)
	}
	clean := filepath.Clean(raw)
	for _, root := range m.allowedRoots() {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(absRoot, clean)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			continue
		}
		return clean, nil
	}
	return "", fmt.Errorf("path outside allowed decoy roots: %s", raw)
}

func validKindExtension(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".txt", ".bak", ".credentials", ".csv", ".log":
		return true
	}
	return false
}

func hashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func hasMarker(content, canaryID string) bool {
	return strings.Contains(content, "# canary_id: "+canaryID)
}

func (m *Manager) knownSHA(canaryID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f, ok := m.files[canaryID]; ok {
		return f.SHA256
	}
	return ""
}

// isOwnDecoy reports whether content is the decoy this agent recorded for the
// canary: either the legacy visible marker or the SHA-256 in the manifest.
// Defense-profile files carry no marker, so the hash is the ownership proof.
func (m *Manager) isOwnDecoy(content, canaryID string) bool {
	if hasMarker(content, canaryID) {
		return true
	}
	known := m.knownSHA(canaryID)
	return known != "" && strings.EqualFold(known, hashText(content))
}

func (m *Manager) suppress(path string, d time.Duration) {
	m.mu.Lock()
	m.suppressed[path] = time.Now().Add(d)
	m.mu.Unlock()
}

func (m *Manager) isSuppressed(path string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.suppressed[path]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(m.suppressed, path)
		return false
	}
	return true
}

func (m *Manager) onAccess(canaryID, process string) {
	m.mu.Lock()
	f, ok := m.files[canaryID]
	m.mu.Unlock()
	if !ok {
		return
	}
	if m.isSuppressed(f.Path) {
		return
	}
	if strings.TrimSpace(process) == "" {
		process = "unknown"
	}
	access := AccessEvent{
		CanaryID:        f.CanaryID,
		DecoyPath:       f.Path,
		AccessMechanism: m.Mechanism(),
		AccessProcess:   process,
	}
	if m.emit != nil {
		m.emit(access)
	}
}

func (m *Manager) snapshot() map[string]File {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]File, len(m.files))
	for id, f := range m.files {
		out[id] = f
	}
	return out
}

func (m *Manager) refreshDetector() {
	if m.det == nil {
		return
	}
	byPath := map[string]File{}
	m.mu.Lock()
	for _, f := range m.files {
		byPath[f.Path] = f
	}
	m.mu.Unlock()
	if err := m.det.Update(byPath); err != nil {
		m.log.Warn("honeytoken detector update failed", "error", err)
	}
}

func (m *Manager) Install(files []File) []EntryResult {
	results := make([]EntryResult, 0, len(files))
	for _, f := range files {
		results = append(results, m.installOne(f))
	}
	m.refreshDetector()
	m.persistManifest()
	return results
}

func (m *Manager) installOne(f File) EntryResult {
	res := EntryResult{CanaryID: f.CanaryID, Path: f.Path}
	if strings.TrimSpace(f.CanaryID) == "" {
		res.Error = "empty canary_id"
		return res
	}
	path, err := m.expandPath(f.Path)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Path = path
	if !validKindExtension(path) {
		res.Error = fmt.Sprintf("decoy file extension not allowed: %s", filepath.Ext(path))
		return res
	}
	if len(f.Content) == 0 || len(f.Content) > MaxContentBytes {
		res.Error = "decoy content must be 1..65536 bytes"
		return res
	}
	if strings.ContainsRune(f.Content, 0) {
		res.Error = "decoy content must be plain text"
		return res
	}
	sha := hashText(f.Content)
	if f.SHA256 != "" && !strings.EqualFold(f.SHA256, sha) {
		res.Error = "decoy content does not match the declared sha256"
		return res
	}
	res.SHA256 = sha
	existing, err := os.ReadFile(path)
	if err == nil {
		if string(existing) == f.Content {
			res.State = "unchanged"
			res.Present = true
			m.register(f, path, res.SHA256)
			return res
		}
		if !m.isOwnDecoy(string(existing), f.CanaryID) {
			res.Error = "refusing to overwrite an existing non-decoy file"
			return res
		}
	} else if !os.IsNotExist(err) {
		res.Error = fmt.Sprintf("read existing file: %v", err)
		return res
	}
	m.suppress(path, suppressWindow)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		res.Error = fmt.Sprintf("create decoy dir: %v", err)
		return res
	}
	if err := os.WriteFile(path, []byte(f.Content), 0o600); err != nil {
		res.Error = fmt.Sprintf("write decoy file: %v", err)
		return res
	}
	if err := excludeIndexerPath(path); err != nil {
		m.log.Warn("honeytoken Windows Search exclusion failed", "path", path, "error", err)
	}
	res.State = "installed"
	res.Present = true
	m.register(f, path, res.SHA256)
	return res
}

func (m *Manager) register(f File, path, sha string) {
	stored := f
	stored.Path = path
	stored.SHA256 = sha
	m.mu.Lock()
	if old, ok := m.files[f.CanaryID]; ok && old.Path != path {
		delete(m.suppressed, old.Path)
	}
	m.suppressed[path] = time.Now().Add(suppressWindow)
	m.files[f.CanaryID] = stored
	m.mu.Unlock()
}

func (m *Manager) Inventory(files []File) []EntryResult {
	results := make([]EntryResult, 0, len(files))
	for _, f := range files {
		results = append(results, m.inventoryOne(f))
	}
	return results
}

func (m *Manager) inventoryOne(f File) EntryResult {
	res := EntryResult{CanaryID: f.CanaryID, Path: f.Path}
	path, err := m.expandPath(f.Path)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Path = path
	m.suppress(path, suppressWindow)
	handle, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			res.State = "missing"
			return res
		}
		res.Error = fmt.Sprintf("inventory open: %v", err)
		return res
	}
	defer handle.Close()
	data, err := io.ReadAll(io.LimitReader(handle, maxReadBytes))
	if err != nil {
		res.Error = fmt.Sprintf("inventory read: %v", err)
		return res
	}
	content := string(data)
	sha := hashText(content)
	res.SHA256 = sha
	expected := f.SHA256
	if expected == "" {
		m.mu.Lock()
		if current, ok := m.files[f.CanaryID]; ok {
			expected = current.SHA256
		}
		m.mu.Unlock()
	}
	if (expected != "" && strings.EqualFold(expected, sha)) ||
		(expected == "" && hasMarker(content, f.CanaryID)) {
		res.Present = true
		res.State = "present"
		return res
	}
	res.Present = false
	res.State = "modified"
	return res
}

func (m *Manager) Remove(files []File) []EntryResult {
	results := make([]EntryResult, 0, len(files))
	for _, f := range files {
		results = append(results, m.removeOne(f))
	}
	m.refreshDetector()
	m.persistManifest()
	return results
}

func (m *Manager) removeOne(f File) EntryResult {
	res := EntryResult{CanaryID: f.CanaryID, Path: f.Path}
	path, err := m.expandPath(f.Path)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Path = path
	m.suppress(path, suppressWindow)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			res.State = "missing"
			m.unregister(f.CanaryID, path)
			return res
		}
		res.Error = fmt.Sprintf("remove read: %v", err)
		return res
	}
	if !m.isOwnDecoy(string(data), f.CanaryID) {
		res.Present = true
		res.State = "kept"
		res.Error = "refusing to remove a non-decoy file"
		return res
	}
	if err := os.Remove(path); err != nil {
		res.Present = true
		res.Error = fmt.Sprintf("remove decoy file: %v", err)
		return res
	}
	if err := unexcludeIndexerPath(path); err != nil {
		m.log.Warn("honeytoken Windows Search exclusion cleanup failed", "path", path, "error", err)
	}
	m.unregister(f.CanaryID, path)
	res.State = "removed"
	return res
}

func (m *Manager) unregister(canaryID, path string) {
	m.mu.Lock()
	if current, ok := m.files[canaryID]; ok && current.Path == path {
		delete(m.files, canaryID)
	}
	m.mu.Unlock()
}

// CapabilityForHost reports the platform mechanism without an active manager,
// used only when the endpoint runtime is not enabled (sensor-only profile).
func CapabilityForHost() string {
	switch runtime.GOOS {
	case "linux":
		return "open-inotify"
	case "windows":
		return "none"
	default:
		return "none"
	}
}
