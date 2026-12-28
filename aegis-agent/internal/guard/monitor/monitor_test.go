package monitor

import "testing"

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
	if ev.Quality != "full" {
		t.Fatalf("quality = %q", ev.Quality)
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
	if ev.Quality != "degraded:pid-reuse-unknown+parent-chain-incomplete" {
		t.Fatalf("quality = %q", ev.Quality)
	}
	if ev.CommandLine != "cmd /c x" {
		t.Fatalf("normalized = %q", ev.CommandLine)
	}
	if ev.CommandLineRaw != "cmd   /c x" {
		t.Fatalf("raw = %q", ev.CommandLineRaw)
	}
}
