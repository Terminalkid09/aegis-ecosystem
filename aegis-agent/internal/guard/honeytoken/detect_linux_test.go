//go:build linux

package honeytoken

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestLinuxInotifyRealRead(t *testing.T) {
	home := t.TempDir()
	events := make(chan AccessEvent, 4)
	mgr := NewManager("agent-linux", home, func(a AccessEvent) { events <- a }, nil)
	defer mgr.Close()
	if mgr.Mechanism() != "open-inotify" {
		t.Skipf("open-inotify unavailable: mechanism=%s", mgr.Mechanism())
	}
	f := makeDecoyFile("canary_linux_1", `~/Desktop/passwords.txt`)
	res := mgr.Install([]File{f})
	if res[0].Error != "" || res[0].State != "installed" {
		t.Fatalf("install failed: %+v", res[0])
	}
	path := filepath.Join(home, "Desktop", "passwords.txt")
	// Let the post-install self-write suppression window expire.
	time.Sleep(400 * time.Millisecond)

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperOpenDecoy$")
	cmd.Env = append(os.Environ(), "AEGIS_HONEYTOKEN_HELPER="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper process failed: %v\n%s", err, string(out))
	}
	var got AccessEvent
	select {
	case got = <-events:
	case <-time.After(3 * time.Second):
		t.Fatal("no DECOY_ACCESS event from real inotify read")
	}
	if got.CanaryID != "canary_linux_1" {
		t.Fatalf("wrong canary: %+v", got)
	}
	if got.AccessMechanism != "open-inotify" {
		t.Fatalf("wrong mechanism: %+v", got)
	}
	if got.DecoyPath != path {
		t.Fatalf("wrong path: %+v", got)
	}
	if got.AccessProcess == "" || got.AccessProcess == "unknown" {
		t.Fatalf("reader attribution failed: %+v", got)
	}
	select {
	case extra := <-events:
		t.Fatalf("expected exactly one event per open, got extra: %+v", extra)
	case <-time.After(300 * time.Millisecond):
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != f.Content {
		t.Fatalf("read modified decoy file: %v", err)
	}
	t.Logf("LIVE_LINUX_INOTIFY PASS mechanism=%s canary=%s process=%s path=%s",
		got.AccessMechanism, got.CanaryID, got.AccessProcess, got.DecoyPath)
}
