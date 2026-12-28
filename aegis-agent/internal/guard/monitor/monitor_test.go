package monitor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestEvaluateHeuristics(t *testing.T) {
	tags := Evaluate("bash", "libreoffice", "curl x | sh; base64 -d")
	if len(tags) != 3 {
		t.Fatalf("tags = %+v", tags)
	}
	if got := Evaluate("mimikatz", "cmd.exe", ""); len(got) != 1 || got[0] != "CREDENTIAL_DUMPING_TOOL_DETECTED" {
		t.Fatalf("dump tags = %+v", got)
	}
}

func TestNewMonitorDefaults(t *testing.T) {
	m := New("a", "h", "Windows", "v", 0, nil, nil)
	if m.String() != "guard-monitor(interval=1s)" {
		t.Fatalf("string = %q", m.String())
	}
}

func TestMakeEventCarriesProvenanceAndExplicitUnknowns(t *testing.T) {
	m := New("a", "h", "Linux", "v", 0, nil, nil)
	ev := m.makeEvent(processInfo{
		PID: 42, PPID: 1, Name: "child", Parent: "init", StartNS: 1234, ChainComplete: true,
	})
	if ev.Provenance != "polling" {
		t.Fatalf("provenance = %q", ev.Provenance)
	}
	if ev.Signature != "unknown" {
		t.Fatalf("signature = %q, want unknown", ev.Signature)
	}
	if ev.SessionID == "" {
		t.Fatal("session id must be a value, not an omission")
	}
	if ev.CommandLineRaw != "" || ev.CommandLine != "" {
		t.Fatalf("unexpected command line: %q / %q", ev.CommandLine, ev.CommandLineRaw)
	}
	// Path, user and command line were not read for this process: the event
	// must say so instead of claiming full quality.
	const want = "degraded:path-unavailable+user-unavailable+command-line-unavailable"
	if ev.Quality != want {
		t.Fatalf("quality = %q, want %q", ev.Quality, want)
	}
}

func TestMakeEventFullQualityWhenDetailsAreAvailable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(path, []byte("sample"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := New("a", "h", "Linux", "v", 0, nil, nil)
	ev := m.makeEvent(processInfo{
		PID: 42, PPID: 0, Name: "sample", StartNS: 1234, ChainComplete: true,
		Path: path, User: "alice", Command: "/tmp/sample --flag",
	})
	if ev.Quality != "full" {
		t.Fatalf("quality = %q, want full", ev.Quality)
	}
	if ev.FileHash == "" {
		t.Fatal("file hash missing for a readable path")
	}
	if ev.Signature == "" {
		t.Fatal("signature must be a value, not an omission")
	}
}

// A parent that is already in the 30 s metadata cache must still contribute
// its executable path to the parent chain. The chain is built from the
// process snapshot, so dropping Path from the cache broke S2 provenance for
// any child of an established process.
func TestScanParentChainCarriesCachedParentPath(t *testing.T) {
	m := New("a", "h", runtime.GOOS, "v", 0, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := m.scan(ctx, false); err != nil {
		t.Fatalf("baseline scan: %v", err)
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("ping", "-n", "3", "127.0.0.1")
	} else {
		cmd = exec.Command("sleep", "2")
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("helper process unavailable: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	deadline := time.Now().Add(2 * time.Second)
	var infos []processInfo
	found := false
	for !found {
		var err error
		infos, err = m.scan(ctx, false)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		for _, info := range infos {
			if info.PID == int32(cmd.Process.Pid) {
				found = true
				break
			}
		}
		if !found {
			if time.Now().After(deadline) {
				t.Fatal("helper process was not observed by scan")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	byPID := make(map[int32]processInfo, len(infos))
	for _, info := range infos {
		byPID[info.PID] = info
	}
	child := byPID[int32(cmd.Process.Pid)]
	parent, ok := byPID[child.PPID]
	if !ok {
		t.Fatalf("parent %d missing from snapshot", child.PPID)
	}
	if parent.Path == "" {
		t.Fatalf("cached parent %d has empty path", parent.PID)
	}
	chain, _ := buildParentChain(child.PPID, byPID)
	if len(chain) == 0 || chain[0].ProcessPath == "" {
		t.Fatalf("parent chain lacks cached parent path: %+v", chain)
	}
	if chain[0].ProcessPath != parent.Path {
		t.Fatalf("chain parent path = %q, want %q", chain[0].ProcessPath, parent.Path)
	}
}

func TestFilterSelfChildrenSkipsAgentHelperProcesses(t *testing.T) {
	created := []processInfo{
		{PID: 101, PPID: 10, Name: "powershell.exe"},
		{PID: 102, PPID: 99, Name: "cmd.exe"},
		{PID: 103, PPID: 10, Name: "powershell.exe"},
	}
	got := filterSelfChildren(created, 10)
	if len(got) != 1 || got[0].PID != 102 {
		t.Fatalf("filtered = %+v, want only PID 102", got)
	}
	if all := filterSelfChildren(created, 0); len(all) != 3 {
		t.Fatalf("selfPID 0 must not filter: %+v", all)
	}
}

func TestMakeEventReportsDegradations(t *testing.T) {
	m := New("a", "h", "Linux", "v", 0, nil, nil)
	ev := m.makeEvent(processInfo{
		PID: 42, PPID: 99, Name: "child", Command: "cmd   /c x", StartNS: 0,
	})
	if ev.Quality != "degraded:pid-reuse-unknown+parent-chain-incomplete+path-unavailable+user-unavailable" {
		t.Fatalf("quality = %q", ev.Quality)
	}
	if ev.CommandLine != "cmd /c x" {
		t.Fatalf("normalized = %q", ev.CommandLine)
	}
	if ev.CommandLineRaw != "cmd   /c x" {
		t.Fatalf("raw = %q", ev.CommandLineRaw)
	}
}
