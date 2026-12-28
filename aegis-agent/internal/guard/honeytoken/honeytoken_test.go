package honeytoken

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeDecoyFile(canaryID, rawPath string) File {
	content := "# canary_id: " + canaryID + "\n# Aegis decoy - fake\nmail.corp.invalid | aegis-decoy | Decoy-fake\n"
	return File{
		CanaryID: canaryID,
		Path:     rawPath,
		Kind:     "password_file",
		Content:  content,
		SHA256:   hashText(content),
	}
}

// TestHelperOpenDecoy is the child-process reader used by the live detector
// tests. Without AEGIS_HONEYTOKEN_HELPER it is a no-op.
func TestHelperOpenDecoy(t *testing.T) {
	path := os.Getenv("AEGIS_HONEYTOKEN_HELPER")
	if path == "" {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("helper open: %v", err)
	}
	defer f.Close()
	_, _ = io.ReadAll(io.LimitReader(f, 256))
	time.Sleep(900 * time.Millisecond)
}

func TestInstallInventoryRemove(t *testing.T) {
	home := t.TempDir()
	var events []AccessEvent
	mgr := NewManager("agent-1", home, func(a AccessEvent) { events = append(events, a) }, nil)
	defer mgr.Close()
	f := makeDecoyFile("canary_abc123", `~/Desktop/passwords.txt`)
	expectedPath := filepath.Join(home, "Desktop", "passwords.txt")

	res := mgr.Install([]File{f})
	if len(res) != 1 || res[0].Error != "" || res[0].State != "installed" || !res[0].Present {
		t.Fatalf("install result = %+v", res)
	}
	if res[0].Path != expectedPath || res[0].SHA256 != f.SHA256 {
		t.Fatalf("install path/sha = %+v", res[0])
	}
	data, err := os.ReadFile(expectedPath)
	if err != nil || string(data) != f.Content {
		t.Fatalf("installed content mismatch: %v", err)
	}

	res = mgr.Install([]File{f})
	if res[0].State != "unchanged" || res[0].Error != "" {
		t.Fatalf("idempotent install = %+v", res[0])
	}

	inv := mgr.Inventory([]File{f})
	if inv[0].Error != "" || !inv[0].Present || inv[0].State != "present" || inv[0].SHA256 != f.SHA256 {
		t.Fatalf("inventory present = %+v", inv[0])
	}

	// Out-of-band deletion: inventory reports missing without recreating it.
	if err := os.Remove(expectedPath); err != nil {
		t.Fatal(err)
	}
	inv = mgr.Inventory([]File{f})
	if inv[0].Present || inv[0].State != "missing" {
		t.Fatalf("inventory after delete = %+v", inv[0])
	}
	if _, err := os.Stat(expectedPath); !os.IsNotExist(err) {
		t.Fatalf("inventory recreated the file")
	}

	// Re-install then remove only when the marker is ours.
	res = mgr.Install([]File{f})
	if res[0].Error != "" || res[0].State != "installed" {
		t.Fatalf("reinstall = %+v", res[0])
	}
	rem := mgr.Remove([]File{f})
	if rem[0].Error != "" || rem[0].State != "removed" || rem[0].Present {
		t.Fatalf("remove = %+v", rem[0])
	}
	if _, err := os.Stat(expectedPath); !os.IsNotExist(err) {
		t.Fatalf("decoy file still exists after remove")
	}
}

func TestInstallSafetyRejections(t *testing.T) {
	home := t.TempDir()
	mgr := NewManager("agent-1", home, nil, nil)
	defer mgr.Close()

	outside := makeDecoyFile("canary_out", `~/secret.txt`)
	if res := mgr.Install([]File{outside}); res[0].Error == "" {
		t.Fatalf("path outside allowed roots accepted: %+v", res[0])
	}
	traversal := makeDecoyFile("canary_trav", `~/Desktop/../secret.txt`)
	if res := mgr.Install([]File{traversal}); res[0].Error == "" {
		t.Fatalf("path traversal accepted: %+v", res[0])
	}
	badSha := makeDecoyFile("canary_sha", `~/Desktop/passwords.txt`)
	badSha.SHA256 = strings.Repeat("0", 64)
	if res := mgr.Install([]File{badSha}); res[0].Error == "" {
		t.Fatalf("sha mismatch accepted: %+v", res[0])
	}
	badExt := makeDecoyFile("canary_ext", `~/Desktop/passwords.exe`)
	if res := mgr.Install([]File{badExt}); res[0].Error == "" {
		t.Fatalf("executable extension accepted: %+v", res[0])
	}

	// Never overwrite an operator file at a decoy path.
	docs := filepath.Join(home, "Documents")
	if err := os.MkdirAll(docs, 0o700); err != nil {
		t.Fatal(err)
	}
	operatorPath := filepath.Join(docs, "credenziali_vpn.txt")
	if err := os.WriteFile(operatorPath, []byte("real operator data"), 0o600); err != nil {
		t.Fatal(err)
	}
	conflict := makeDecoyFile("canary_conflict", `~/Documents/credenziali_vpn.txt`)
	if res := mgr.Install([]File{conflict}); res[0].Error == "" || !strings.Contains(res[0].Error, "non-decoy") {
		t.Fatalf("overwrite of operator file was not refused: %+v", res[0])
	}
	// Remove must never delete a non-decoy file either.
	if rem := mgr.Remove([]File{conflict}); rem[0].Error == "" || rem[0].State != "kept" {
		t.Fatalf("remove of operator file was not refused: %+v", rem[0])
	}
	if data, err := os.ReadFile(operatorPath); err != nil || string(data) != "real operator data" {
		t.Fatalf("operator file modified: %v", err)
	}
}

func TestDefenseContentWithoutMarkerUsesManifestHash(t *testing.T) {
	home := t.TempDir()
	mgr := NewManager("agent-1", home, nil, nil)
	defer mgr.Close()
	content := "# Saved logins - corp.local\nhttps://vpn.corp.local/ | m.rossi | K7m2pQ9xL4vR!38\n"
	f := File{
		CanaryID: "canary_defense",
		Path:     `~/Desktop/passwords.txt`,
		Kind:     "password_file",
		Content:  content,
		SHA256:   hashText(content),
	}
	path := filepath.Join(home, "Desktop", "passwords.txt")
	if res := mgr.Install([]File{f}); res[0].Error != "" || res[0].State != "installed" {
		t.Fatalf("defense install = %+v", res[0])
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != content {
		t.Fatalf("installed content mismatch: %v", err)
	}
	if strings.Contains(string(data), "canary_id") {
		t.Fatalf("defense content contains a visible canary marker: %q", string(data))
	}
	inv := mgr.Inventory([]File{f})
	if inv[0].Error != "" || !inv[0].Present || inv[0].State != "present" {
		t.Fatalf("defense inventory = %+v", inv[0])
	}

	// The manifest hash allows replacing our own defense decoy with new content.
	updated := f
	updated.Content = "# Saved logins - corp.local\nhttps://mail.corp.local/ | m.rossi | N8x4tR2wQ7pL!52\n"
	updated.SHA256 = hashText(updated.Content)
	if res := mgr.Install([]File{updated}); res[0].Error != "" || res[0].State != "installed" {
		t.Fatalf("defense reinstall with new content = %+v", res[0])
	}

	// A real file placed at the decoy path is never overwritten or removed.
	if err := os.WriteFile(path, []byte("operator data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := mgr.Install([]File{updated}); res[0].Error == "" || !strings.Contains(res[0].Error, "non-decoy") {
		t.Fatalf("operator file overwrite not refused: %+v", res[0])
	}
	if rem := mgr.Remove([]File{updated}); rem[0].Error == "" || rem[0].State != "kept" {
		t.Fatalf("operator file remove not refused: %+v", rem[0])
	}
}

func TestReadDoesNotModifyDecoy(t *testing.T) {
	home := t.TempDir()
	mgr := NewManager("agent-1", home, nil, nil)
	defer mgr.Close()
	f := makeDecoyFile("canary_read", `~/Documents/credenziali_vpn.txt`)
	if res := mgr.Install([]File{f}); res[0].Error != "" {
		t.Fatalf("install: %+v", res[0])
	}
	path := filepath.Join(home, "Documents", "credenziali_vpn.txt")
	before, _ := os.ReadFile(path)
	handle, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(handle)
	handle.Close()
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || hashText(string(after)) != f.SHA256 {
		t.Fatalf("read modified the decoy file")
	}
}

func TestCleanupRemovesDefenseDecoyByManifestHash(t *testing.T) {
	home := t.TempDir()
	mgr := NewManager("agent-1", home, nil, nil)
	defer mgr.Close()
	content := "https://mail.corp.local/ | m.rossi | K7m2pQ9xL4vR!38\n"
	f := File{
		CanaryID: "canary_cleanup_defense",
		Path:     `~/Documents/credenziali_vpn.txt`,
		Kind:     "password_file",
		Content:  content,
		SHA256:   hashText(content),
	}
	if res := mgr.Install([]File{f}); res[0].Error != "" {
		t.Fatalf("install failed: %+v", res[0])
	}
	stateDir := filepath.Join(home, ".aegis")
	results, err := CleanupInstalled(stateDir)
	if err != nil || len(results) != 1 || results[0].State != "removed" {
		t.Fatalf("cleanup defense = %+v err=%v", results, err)
	}
	if _, err := os.Stat(filepath.Join(home, "Documents", "credenziali_vpn.txt")); !os.IsNotExist(err) {
		t.Fatalf("defense decoy survived cleanup: %v", err)
	}
}

func TestCleanupInstalledRemovesOnlyMarkedDecoys(t *testing.T) {
	home := t.TempDir()
	mgr := NewManager("agent-1", home, nil, nil)
	defer mgr.Close()
	first := makeDecoyFile("canary_cleanup_one", `~/Desktop/passwords.txt`)
	second := makeDecoyFile("canary_cleanup_two", `~/Documents/credenziali_vpn.txt`)
	if res := mgr.Install([]File{first, second}); res[0].Error != "" || res[1].Error != "" {
		t.Fatalf("install failed: %+v", res)
	}
	secondPath := filepath.Join(home, "Documents", "credenziali_vpn.txt")
	if err := os.WriteFile(secondPath, []byte("operator replaced this file"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(home, ".aegis")
	results, err := CleanupInstalled(stateDir)
	if err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("cleanup results = %+v", results)
	}
	firstPath := filepath.Join(home, "Desktop", "passwords.txt")
	if _, err := os.Stat(firstPath); !os.IsNotExist(err) {
		t.Fatalf("decoy file survived cleanup: %v", err)
	}
	if data, err := os.ReadFile(secondPath); err != nil || string(data) != "operator replaced this file" {
		t.Fatalf("non-decoy file changed or removed: %q err=%v", string(data), err)
	}
	if _, err := os.Stat(ManifestPath(stateDir)); err != nil {
		t.Fatalf("manifest should keep the kept entry: %v", err)
	}
}
