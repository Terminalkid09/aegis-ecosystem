package fim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
)

func TestFIMEmitsFileModified(t *testing.T) {
	dir := t.TempDir()
	events := make(chan event.Event, 8)
	m, err := New("agent-1", "Linux", "4.3", "host", func(ev event.Event) { events <- ev }, nil)
	if err != nil {
		t.Skipf("fsnotify non disponibile: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	defer m.Close()
	if count, missing, err := m.Apply([]string{dir}, false); err != nil || count != 1 || len(missing) != 0 {
		t.Fatalf("apply count=%d missing=%v err=%v", count, missing, err)
	}
	path := filepath.Join(dir, "new.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-events:
		if ev.EventType != "FILE_MODIFIED" || ev.ProcessPath != "FILE" || ev.FileHash == "" {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nessun evento FIM")
	}
	if m.Available() != true {
		t.Fatal("monitor non disponibile")
	}
}

func TestFIMRecursiveNewDirectoryDoesNotDeadlock(t *testing.T) {
	dir := t.TempDir()
	events := make(chan event.Event, 32)
	m, err := New("agent-1", "Linux", "4.3", "host", func(ev event.Event) { events <- ev }, nil)
	if err != nil {
		t.Skipf("fsnotify non disponibile: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	defer m.Close()
	if _, _, err := m.Apply([]string{dir}, true); err != nil {
		t.Fatalf("apply: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	// Receiving the directory event proves the FIM loop survived addTree for
	// the newly created directory; before the fix handle held m.mu while
	// addTree tried to lock it again and the loop deadlocked here.
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.ProcessName == "sub" {
				goto writeChild
			}
		case <-deadline:
			t.Fatal("FIM deadlocked or lost the new directory event")
		}
	}

writeChild:
	child := filepath.Join(sub, "child.txt")
	if err := os.WriteFile(child, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline = time.After(3 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.ProcessName == "child.txt" {
				return
			}
		case <-deadline:
			t.Fatal("file in a newly created recursive directory was not watched")
		}
	}
}

func TestFIMBaselineStaysWithinCapsAfterChanges(t *testing.T) {
	m, err := New("agent-1", "Linux", "4.3", "host", nil, nil)
	if err != nil {
		t.Skipf("fsnotify non disponibile: %v", err)
	}
	defer m.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.baselineFiles = MaxBaselineFiles
	m.mu.Unlock()
	m.handle(fsnotify.Event{Name: path, Op: fsnotify.Create})
	m.mu.Lock()
	if _, stored := m.baseline[path]; stored || m.baselineFiles != MaxBaselineFiles {
		m.mu.Unlock()
		t.Fatal("FIM event bypassed the baseline file cap")
	}
	m.baseline = make(map[string]string)
	m.baselineSize = make(map[string]int64)
	m.lastEventMS = make(map[string]int64)
	m.baselineFiles = 0
	m.baselineBytes = 0
	m.mu.Unlock()
	m.handle(fsnotify.Event{Name: path, Op: fsnotify.Create})
	m.mu.Lock()
	if _, tracked := m.baselineSize[path]; !tracked || m.baselineFiles != 1 || m.baselineBytes != int64(len("payload")) {
		m.mu.Unlock()
		t.Fatalf("tracked baseline not recorded: files=%d bytes=%d", m.baselineFiles, m.baselineBytes)
	}
	m.mu.Unlock()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m.handle(fsnotify.Event{Name: path, Op: fsnotify.Remove})
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, tracked := m.baselineSize[path]; tracked || m.baselineFiles != 0 || m.baselineBytes != 0 {
		t.Fatalf("deleted file still counted in baseline: files=%d bytes=%d", m.baselineFiles, m.baselineBytes)
	}
}

func TestFIMBaselineStopsAtByteLimit(t *testing.T) {
	m, err := New("agent-1", "Linux", "4.3", "host", nil, nil)
	if err != nil {
		t.Skipf("fsnotify non disponibile: %v", err)
	}
	defer m.Close()
	path := filepath.Join(t.TempDir(), "large.txt")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.baselineBytes = MaxBaselineBytes
	m.mu.Unlock()
	m.hashBaseline(path)
	m.mu.Lock()
	_, stored := m.baseline[path]
	bytes := m.baselineBytes
	m.mu.Unlock()
	if stored || bytes != MaxBaselineBytes {
		t.Fatalf("baseline added %q past its byte limit: stored=%v bytes=%d", path, stored, bytes)
	}
}

func TestFIMDirectoryEventsNotHiddenBySingleFileWatch(t *testing.T) {
	dir := t.TempDir()
	single := filepath.Join(dir, "single.txt")
	other := filepath.Join(dir, "other.txt")
	for _, path := range []string{single, other} {
		if err := os.WriteFile(path, []byte("baseline"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	events := make(chan event.Event, 16)
	m, err := New("agent-1", "Linux", "4.3", "host", func(ev event.Event) { events <- ev }, nil)
	if err != nil {
		t.Skipf("fsnotify non disponibile: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	defer m.Close()
	if _, _, err := m.Apply([]string{dir, single}, false); err != nil {
		t.Fatalf("apply: %v", err)
	}
	// Let the watcher register before producing the change.
	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(other, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.ProcessName == "other.txt" {
				return
			}
		case <-deadline:
			t.Fatal("directory event hidden by an unrelated single-file watch")
		}
	}
}

func TestFIMExcludesDecoyPath(t *testing.T) {
	dir := t.TempDir()
	decoy := filepath.Join(dir, "passwords.txt")
	if err := os.WriteFile(decoy, []byte("# canary_id: c1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	events := make(chan event.Event, 8)
	m, err := New("agent-1", "Linux", "4.3", "host", func(ev event.Event) { events <- ev }, nil)
	if err != nil {
		t.Skipf("fsnotify non disponibile: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	defer m.Close()
	m.SetExclude(func(path string) bool { return filepath.Clean(path) == decoy })
	if count, _, err := m.Apply([]string{dir}, false); err != nil || count != 1 {
		t.Fatalf("apply count=%d err=%v", count, err)
	}
	m.mu.Lock()
	_, hashed := m.baseline[decoy]
	m.mu.Unlock()
	if hashed {
		t.Fatal("decoy entered the FIM baseline")
	}
	if err := os.WriteFile(decoy, []byte("# canary_id: c1\nchanged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-events:
		if ev.ProcessName == "passwords.txt" {
			t.Fatalf("decoy produced a FIM event: %+v", ev)
		}
	case <-time.After(500 * time.Millisecond):
	}
	other := filepath.Join(dir, "operator.txt")
	if err := os.WriteFile(other, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.ProcessName != "operator.txt" {
				t.Fatalf("unexpected event: %+v", ev)
			}
			return
		case <-deadline:
			t.Fatal("no FIM event for non-decoy file")
		}
	}
}

func TestFIMRecordsWatcherErrors(t *testing.T) {
	m, err := New("agent-1", "Linux", "4.3", "host", nil, nil)
	if err != nil {
		t.Skipf("fsnotify non disponibile: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	defer m.Close()

	m.mu.Lock()
	watcher := m.watcher
	m.mu.Unlock()
	if watcher == nil {
		t.Fatal("watcher not created")
	}
	select {
	case watcher.Errors <- errors.New("watch queue overflow"):
	case <-time.After(2 * time.Second):
		t.Fatal("FIM loop did not read watcher error")
	}
	deadline := time.Now().Add(2 * time.Second)
	for m.Errors() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("watcher error was not counted")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := m.LastError(); !strings.Contains(got, "watch queue overflow") {
		t.Fatalf("last error = %q, want watcher error text", got)
	}
}

func TestFIMBecomesUnavailableWhenWatcherCloses(t *testing.T) {
	m, err := New("agent-1", "Linux", "4.3", "host", nil, nil)
	if err != nil {
		t.Skipf("fsnotify non disponibile: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	defer m.Close()

	m.mu.Lock()
	watcher := m.watcher
	m.mu.Unlock()
	if watcher == nil {
		t.Fatal("watcher not created")
	}
	if err := watcher.Close(); err != nil {
		t.Fatalf("close watcher: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for m.Available() {
		if time.Now().After(deadline) {
			t.Fatal("FIM still reports available after the watcher closed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := m.LastError(); got != "watcher-closed" {
		t.Fatalf("last error = %q, want watcher-closed", got)
	}
	if _, _, err := m.Apply([]string{t.TempDir()}, false); err == nil {
		t.Fatal("Apply succeeded on a stopped watcher")
	}
}
