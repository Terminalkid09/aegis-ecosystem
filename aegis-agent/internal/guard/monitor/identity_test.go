package monitor

import (
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/platform"
)

func TestDiffProcessesDoesNotDuplicateWhenStartArrivesLate(t *testing.T) {
	first := []processInfo{{PID: 42, Name: "child", StartNS: 0}}
	current, starts, created := diffProcesses(nil, nil, first)
	if len(created) != 1 {
		t.Fatalf("first snapshot created = %d, want 1", len(created))
	}
	if _, ok := current[platform.ProcessKey(42, 0)]; !ok {
		t.Fatalf("pid-only key missing: %v", current)
	}

	second := []processInfo{{PID: 42, Name: "child", StartNS: 1234}}
	current, starts, created = diffProcesses(current, starts, second)
	if len(created) != 0 {
		t.Fatalf("late start created a second identity: %+v", created)
	}
	if starts[42] != 1234 {
		t.Fatalf("start = %d, want 1234", starts[42])
	}
	if _, ok := current[platform.ProcessKey(42, 1234)]; !ok {
		t.Fatalf("start key missing: %v", current)
	}

	current, starts, created = diffProcesses(current, starts, second)
	if len(created) != 0 {
		t.Fatalf("steady snapshot created = %d, want 0", len(created))
	}
}

func TestDiffProcessesDoesNotDuplicateWhenStartTemporarilyMissing(t *testing.T) {
	current, starts, created := diffProcesses(nil, nil, []processInfo{{PID: 7, Name: "svc", StartNS: 900}})
	if len(created) != 1 {
		t.Fatalf("first created = %d, want 1", len(created))
	}
	current, starts, created = diffProcesses(current, starts, []processInfo{{PID: 7, Name: "svc", StartNS: 0}})
	if len(created) != 0 {
		t.Fatalf("missing start created = %d, want 0", len(created))
	}
	if starts[7] != 900 {
		t.Fatalf("start = %d, want 900", starts[7])
	}
	_, _, created = diffProcesses(current, starts, []processInfo{{PID: 7, Name: "svc", StartNS: 900}})
	if len(created) != 0 {
		t.Fatalf("restored start created = %d, want 0", len(created))
	}
}

func TestDiffProcessesDetectsPIDReuse(t *testing.T) {
	current, starts, created := diffProcesses(nil, nil, []processInfo{{PID: 42, Name: "first", StartNS: 100}})
	if len(created) != 1 {
		t.Fatalf("first created = %d, want 1", len(created))
	}
	current, starts, created = diffProcesses(current, starts, []processInfo{{PID: 42, Name: "second", StartNS: 200}})
	if len(created) != 1 || created[0].Name != "second" {
		t.Fatalf("reuse created = %+v, want the second process", created)
	}
}

func TestDiffProcessesTreatsReappearingPIDAsNew(t *testing.T) {
	current, starts, created := diffProcesses(nil, nil, []processInfo{{PID: 42, Name: "first", StartNS: 100}})
	if len(created) != 1 {
		t.Fatalf("first created = %d, want 1", len(created))
	}
	current, starts, created = diffProcesses(current, starts, nil)
	if len(created) != 0 {
		t.Fatalf("gap created = %d, want 0", len(created))
	}
	if _, ok := starts[42]; ok {
		t.Fatalf("stale PID retained: %v", starts)
	}
	current, starts, created = diffProcesses(current, starts, []processInfo{{PID: 42, Name: "again", StartNS: 100}})
	if len(created) != 1 || created[0].Name != "again" {
		t.Fatalf("reappearance created = %+v, want a new event", created)
	}
}
