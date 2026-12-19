package honeytoken

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const manifestFilename = "honeytokens.json"

type manifestFile struct {
	CanaryID string `json:"canary_id"`
	Path     string `json:"path"`
	Kind     string `json:"kind,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

type decoyManifest struct {
	Version int            `json:"version"`
	Files   []manifestFile `json:"files"`
}

// ManifestPath is where the agent records installed decoys so the cleanup
// command can remove them on uninstall without re-declaring the registry.
func ManifestPath(stateDir string) string {
	return filepath.Join(stateDir, manifestFilename)
}

func (m *Manager) persistManifest() {
	if m == nil || strings.TrimSpace(m.stateDir) == "" {
		return
	}
	m.mu.Lock()
	entries := make([]manifestFile, 0, len(m.files))
	for _, f := range m.files {
		entries = append(entries, manifestFile{CanaryID: f.CanaryID, Path: f.Path, Kind: f.Kind, SHA256: f.SHA256})
	}
	m.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	data, err := json.MarshalIndent(decoyManifest{Version: 1, Files: entries}, "", "  ")
	if err != nil {
		m.log.Warn("honeytoken manifest encode failed", "error", err)
		return
	}
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		m.log.Warn("honeytoken manifest dir failed", "error", err)
		return
	}
	path := ManifestPath(m.stateDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		m.log.Warn("honeytoken manifest write failed", "error", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		m.log.Warn("honeytoken manifest rename failed", "error", err)
	}
}

func readManifest(stateDir string) (decoyManifest, error) {
	data, err := os.ReadFile(ManifestPath(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return decoyManifest{Version: 1}, nil
		}
		return decoyManifest{}, err
	}
	var manifest decoyManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return decoyManifest{}, fmt.Errorf("honeytoken manifest: %w", err)
	}
	return manifest, nil
}

// CleanupResult reports one decoy handled by the uninstall cleanup command.
type CleanupResult struct {
	CanaryID string `json:"canary_id"`
	Path     string `json:"path"`
	State    string `json:"state"`
	Error    string `json:"error,omitempty"`
}

// CleanupInstalled removes every decoy recorded in the manifest whose content
// still carries the matching canary marker. Non-decoy files are never removed;
// the manifest is rewritten with anything that could not be removed.
func CleanupInstalled(stateDir string) ([]CleanupResult, error) {
	manifest, err := readManifest(stateDir)
	if err != nil {
		return nil, err
	}
	results := make([]CleanupResult, 0, len(manifest.Files))
	remaining := make([]manifestFile, 0)
	for _, entry := range manifest.Files {
		res := CleanupResult{CanaryID: entry.CanaryID, Path: entry.Path}
		if strings.TrimSpace(entry.CanaryID) == "" || !filepath.IsAbs(entry.Path) {
			res.State = "kept"
			res.Error = "invalid manifest entry"
			results = append(results, res)
			continue
		}
		data, readErr := os.ReadFile(entry.Path)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				_ = unexcludeIndexerPath(entry.Path)
				res.State = "missing"
				results = append(results, res)
				continue
			}
			res.State = "error"
			res.Error = readErr.Error()
			results = append(results, res)
			remaining = append(remaining, entry)
			continue
		}
		if !hasMarker(string(data), entry.CanaryID) &&
			(entry.SHA256 == "" || !strings.EqualFold(entry.SHA256, hashText(string(data)))) {
			res.State = "kept"
			res.Error = "refusing to remove a non-decoy file"
			results = append(results, res)
			remaining = append(remaining, entry)
			continue
		}
		if rmErr := os.Remove(entry.Path); rmErr != nil {
			res.State = "error"
			res.Error = rmErr.Error()
			results = append(results, res)
			remaining = append(remaining, entry)
			continue
		}
		_ = unexcludeIndexerPath(entry.Path)
		res.State = "removed"
		results = append(results, res)
	}
	path := ManifestPath(stateDir)
	if len(remaining) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return results, err
		}
		return results, nil
	}
	data, err := json.MarshalIndent(decoyManifest{Version: 1, Files: remaining}, "", "  ")
	if err != nil {
		return results, err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return results, err
	}
	return results, nil
}
