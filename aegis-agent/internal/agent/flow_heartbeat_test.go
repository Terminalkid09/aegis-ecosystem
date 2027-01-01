package agent

import (
	"path/filepath"
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/identity"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

// TestCapabilitiesReportsFlowSourceAndCounters locks the capability surface
// consumed by Brain normalization before the sensor heartbeat path.
func TestCapabilitiesReportsFlowSourceAndCounters(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	a := New(cfg, identity.NewStore(filepath.Join(t.TempDir(), "token.json")),
		transport.New(nil), fakeCollector{}, testLogger())
	table := flow.NewTable(8, func(flow.Record) {})
	table.SetSensor(flow.SensorProc)
	table.SetSourceStatus("degraded", "conntrack_unavailable", flow.SensorProc, "unavailable")
	a.flowTable = table
	caps := a.capabilities()
	if caps["flow_sensor"] != flow.SensorProc {
		t.Fatalf("flow_sensor = %v", caps["flow_sensor"])
	}
	if caps["flow_source_health"] != "degraded" || caps["flow_source_reason"] != "conntrack_unavailable" {
		t.Fatalf("flow source capability = %v/%v", caps["flow_source_health"], caps["flow_source_reason"])
	}
	if caps["flow_source_fallback"] != flow.SensorProc || caps["flow_counters"] != "unavailable" {
		t.Fatalf("flow fallback/counters = %v/%v", caps["flow_source_fallback"], caps["flow_counters"])
	}
	if _, ok := caps["flow_source_dropped"]; !ok {
		t.Fatal("flow_source_dropped missing from capabilities")
	}
}

// TestSensorStateReportsFlowSourceAndCounters locks the heartbeat surface
// that the Brain maps for flow health and counter provenance. Linux live
// tests prove the source sets these values; this test proves the agent
// forwards each counter mode and degraded/fallback status without dropping
// or rewriting it.
func TestSensorStateReportsFlowSourceAndCounters(t *testing.T) {
	cases := []struct {
		name     string
		sensor   string
		health   string
		reason   string
		fallback string
		counters string
		dropped  int64
	}{
		{
			name:     "conntrack_dump_refresh",
			sensor:   flow.SensorConntrack,
			health:   "ok",
			counters: "conntrack_dump_refresh",
		},
		{
			name:     "conntrack_acct_off",
			sensor:   flow.SensorConntrack,
			health:   "ok",
			counters: "unavailable_acct_off",
			dropped:  3,
		},
		{
			name:     "af_packet",
			sensor:   flow.SensorAFPacket,
			health:   "ok",
			counters: "packet_capture",
		},
		{
			name:     "proc_fallback",
			sensor:   flow.SensorProc,
			health:   "degraded",
			reason:   "conntrack_unavailable",
			fallback: flow.SensorProc,
			counters: "unavailable",
			dropped:  2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig("http://127.0.0.1:1")
			a := New(cfg, identity.NewStore(filepath.Join(t.TempDir(), "token.json")),
				transport.New(nil), fakeCollector{}, testLogger())
			table := flow.NewTable(8, func(flow.Record) {})
			table.SetSensor(tc.sensor)
			table.SetSourceStatus(tc.health, tc.reason, tc.fallback, tc.counters)
			a.flowTable = table
			a.flowDropped.Store(tc.dropped)

			state := a.sensorState()
			if state["flow_sensor"] != tc.sensor {
				t.Fatalf("flow_sensor = %v, want %q", state["flow_sensor"], tc.sensor)
			}
			if state["flow_counters"] != tc.counters {
				t.Fatalf("flow_counters = %v, want %q", state["flow_counters"], tc.counters)
			}
			if state["flow_source_health"] != tc.health {
				t.Fatalf("flow_source_health = %v, want %q", state["flow_source_health"], tc.health)
			}
			if state["flow_source_reason"] != tc.reason {
				t.Fatalf("flow_source_reason = %v, want %q", state["flow_source_reason"], tc.reason)
			}
			if state["flow_source_fallback"] != tc.fallback {
				t.Fatalf("flow_source_fallback = %v, want %q", state["flow_source_fallback"], tc.fallback)
			}
			if state["flow_dropped"] != tc.dropped {
				t.Fatalf("flow_dropped = %v, want %d", state["flow_dropped"], tc.dropped)
			}
			if state["flow_owner_enriched"] != int64(0) {
				t.Fatalf("flow_owner_enriched = %v, want 0", state["flow_owner_enriched"])
			}
			if state["flow_open_emitted"] != int64(0) || state["flow_update_emitted"] != int64(0) {
				t.Fatalf("flow realtime counters = %v/%v, want 0/0", state["flow_open_emitted"], state["flow_update_emitted"])
			}
		})
	}
}
