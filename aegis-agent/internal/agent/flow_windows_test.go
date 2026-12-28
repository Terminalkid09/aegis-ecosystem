//go:build windows

package agent

import (
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

func TestApplyWindowsFlowSourceStatus(t *testing.T) {
	tb := flow.NewTable(4, func(flow.Record) {})
	tb.SetSensor(flow.SensorProc)
	tb.SetSourceStatus("ok", "", "", "unavailable")

	// ETW disabled/not configured must not overwrite the startup proc status.
	if applyWindowsFlowSourceStatus(tb, false, false, "binary-missing") {
		t.Fatal("unconfigured ETW reported active")
	}
	if st := tb.Stats(); st.Sensor != flow.SensorProc || st.SourceHealth != "ok" {
		t.Fatalf("unconfigured ETW changed status: %+v", st)
	}

	// Running ETW becomes the active producer; the owner-table poll is skipped.
	if !applyWindowsFlowSourceStatus(tb, true, true, "") {
		t.Fatal("running ETW did not become active")
	}
	st := tb.Stats()
	if st.Sensor != flow.SensorETW || st.SourceHealth != "ok" || st.SourceFallback != "" || st.Counters != "unavailable" {
		t.Fatalf("ETW active status = %+v", st)
	}

	// A stopped/failing helper is degraded and falls back to proc.
	if applyWindowsFlowSourceStatus(tb, true, false, "binary-missing") {
		t.Fatal("stopped ETW reported active")
	}
	st = tb.Stats()
	if st.Sensor != flow.SensorProc || st.SourceHealth != "degraded" || st.SourceReason != "etw_binary_missing" || st.SourceFallback != flow.SensorProc || st.Counters != "unavailable" {
		t.Fatalf("ETW degraded status = %+v", st)
	}
	if got := etwDegradedReason(""); got != "etw_unavailable" {
		t.Fatalf("empty reason = %q, want etw_unavailable", got)
	}
	if got := etwDegradedReason("hash mismatch"); got != "etw_hash_mismatch" {
		t.Fatalf("sanitized reason = %q, want etw_hash_mismatch", got)
	}
}
