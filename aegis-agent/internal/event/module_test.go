package event

import (
	"encoding/json"
	"testing"
)

// TestKernelModuleChangeNeedsNoPID pins the S3 contract decision: a module
// diff is a host observation, and /proc/modules does not expose the PID that
// loaded a module. The event must validate and round-trip without a fabricated
// observer PID.
func TestKernelModuleChangeNeedsNoPID(t *testing.T) {
	line := `{"agent_id":"a1","event_type":"KERNEL_MODULE_CHANGE",` +
		`"timestamp":"2026-12-13T10:00:00Z","schema_version":2,` +
		`"module_name":"tun","module_action":"added","module_count":42,` +
		`"provenance":"proc-modules"}`
	var ev Event
	if err := DecodeStrict([]byte(line), &ev); err != nil {
		t.Fatalf("KERNEL_MODULE_CHANGE rejected: %v", err)
	}
	if ev.PID != 0 {
		t.Fatalf("pid = %d, want absent", ev.PID)
	}
	if ev.ModuleName != "tun" || ev.ModuleAction != "added" || ev.ModuleCount != 42 {
		t.Fatalf("module fields lost: %+v", ev)
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("event did not validate: %v", err)
	}
}

// TestKernelModuleChangeRoundTrip keeps the fields a consumer reads stable.
func TestKernelModuleChangeRoundTrip(t *testing.T) {
	ev := Event{
		AgentID:        "a1",
		EventType:      EventTypeKernelModuleChange,
		ModuleName:     "nf_tables",
		ModuleAction:   "removed",
		ModuleLoadPath: "",
		ModuleCount:    41,
		Provenance:     "proc-modules",
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var back Event
	if err := DecodeStrict(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.ModuleName != "nf_tables" || back.ModuleAction != "removed" || back.ModuleCount != 41 {
		t.Fatalf("round trip lost fields: %+v", back)
	}
}
