//go:build windows

package honeytoken

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample4663 = `<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4663</EventID><EventRecordID>4242</EventRecordID></System><EventData><Data Name="ObjectName">\Device\HarddiskVolume3\Users\alice\Desktop\passwords.txt</Data><Data Name="ProcessName">C:\Windows\System32\notepad.exe</Data><Data Name="ProcessId">0x1234</Data><Data Name="AccessMask">0x1</Data></EventData></Event></Events>`

func TestParse4663AndMatch(t *testing.T) {
	events, err := parse4663([]byte(sample4663))
	if err != nil || len(events) != 1 {
		t.Fatalf("parse4663: %v len=%d", err, len(events))
	}
	if events[0].System.EventID != 4663 || events[0].System.EventRecordID != 4242 {
		t.Fatalf("system fields: %+v", events[0].System)
	}
	files := map[string]File{
		`C:\Users\alice\Desktop\passwords.txt`: {CanaryID: "canary_win", Path: `C:\Users\alice\Desktop\passwords.txt`},
	}
	data := map[string]string{}
	for _, item := range events[0].EventData.Items {
		data[item.Name] = item.Value
	}
	if f, ok := matchWatchedPath(data["ObjectName"], files); !ok || f.CanaryID != "canary_win" {
		t.Fatalf("device path did not match: ok=%v f=%+v", ok, f)
	}
	if baseName(data["ProcessName"]) != "notepad.exe" {
		t.Fatalf("process base name: %s", baseName(data["ProcessName"]))
	}
	if _, ok := matchWatchedPath(`C:\Users\alice\Desktop\other.txt`, files); ok {
		t.Fatalf("unrelated file matched")
	}
}

func TestParse4663ConcatenatedRoots(t *testing.T) {
	two := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4663</EventID><EventRecordID>1</EventRecordID></System></Event><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4663</EventID><EventRecordID>2</EventRecordID></System></Event>`
	events, err := parse4663([]byte(two))
	if err != nil || len(events) != 2 {
		t.Fatalf("parse concatenated: err=%v len=%d", err, len(events))
	}
	if events[0].System.EventRecordID != 1 || events[1].System.EventRecordID != 2 {
		t.Fatalf("record ids: %+v", events)
	}
}

func TestAuditPolicyCheckDoesNotPanic(t *testing.T) {
	_ = auditFileSystemEnabled()
}

// TestLiveWindows4663 is the real Windows acceptance run (H3/H5). It needs
// elevation (SeSecurityPrivilege) and File System success auditing enabled.
// Run with AEGIS_HONEYTOKEN_LIVE=1 and filter on this test.
func TestMechanismNoneWhenPolicyOff(t *testing.T) {
	if auditFileSystemEnabled() {
		t.Skip("File System auditing is enabled on this host")
	}
	mgr := NewManager("agent-off", t.TempDir(), nil, nil)
	defer mgr.Close()
	if got := mgr.Mechanism(); got != "none" {
		t.Fatalf("policy off must report none, got %q", got)
	}
}

func TestLiveWindows4663(t *testing.T) {
	if os.Getenv("AEGIS_HONEYTOKEN_LIVE") != "1" {
		t.Skip("set AEGIS_HONEYTOKEN_LIVE=1 and run elevated for the live 4663 check")
	}
	home := t.TempDir()
	events := make(chan AccessEvent, 4)
	mgr := NewManager("agent-win", home, func(a AccessEvent) { events <- a }, nil)
	defer mgr.Close()
	if mgr.Mechanism() != "audit-4663" {
		t.Skipf("audit-4663 unavailable (mechanism=%s); needs elevation and File System success auditing", mgr.Mechanism())
	}
	f := makeDecoyFile("canary_win_live", `%USERPROFILE%\Desktop\passwords.txt`)
	res := mgr.Install([]File{f})
	if res[0].Error != "" || res[0].State != "installed" {
		t.Fatalf("install failed: %+v", res[0])
	}
	path := filepath.Join(home, "Desktop", "passwords.txt")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("decoy file missing: %v", err)
	}
	// Wait past the self-write suppression and the first 4663 baseline poll.
	time.Sleep(1500 * time.Millisecond)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperOpenDecoy$")
	cmd.Env = append(os.Environ(), "AEGIS_HONEYTOKEN_HELPER="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper process failed: %v\n%s", err, string(out))
	}
	var got AccessEvent
	select {
	case got = <-events:
	case <-time.After(10 * time.Second):
		t.Fatal("no DECOY_ACCESS event from Security 4663")
	}
	if got.CanaryID != "canary_win_live" || got.AccessMechanism != "audit-4663" {
		t.Fatalf("unexpected event: %+v", got)
	}
	if got.AccessProcess == "" || got.AccessProcess == "unknown" {
		t.Fatalf("process not identified: %+v", got)
	}
	if !strings.Contains(strings.ToLower(got.AccessProcess), "honeytoken") {
		t.Logf("process observed: %s", got.AccessProcess)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != f.Content {
		t.Fatalf("read modified decoy file: %v", err)
	}
	t.Logf("LIVE_WINDOWS_4663 PASS mechanism=%s canary=%s process=%s path=%s",
		got.AccessMechanism, got.CanaryID, got.AccessProcess, got.DecoyPath)
}
