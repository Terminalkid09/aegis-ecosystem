package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/outbox"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/telemetry"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

const telemetryCapContractRequiredEnv = "AEGIS_TELEMETRY_CAP_CONTRACT_REQUIRED"

// TestTelemetryCapPayloadContract is prepared for the telemetry 25/50 contract
// in docs/benchmarks/5.0/sensor-inventory.md §12.5. It stays skipped until
// telemetry.Snapshot carries the proposed fields; it then checks that the
// METRICS_REPORT paths put them at top level exactly where the lists are sent.
// Set AEGIS_TELEMETRY_CAP_CONTRACT_REQUIRED=1 to fail instead of skipping.
func TestTelemetryCapPayloadContract(t *testing.T) {
	snap := proposedCapSnapshot(t)

	t.Run("sensor_profile", func(t *testing.T) {
		var received map[string]any
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
				t.Errorf("decode telemetry payload: %v", err)
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}))
		defer server.Close()

		cfg := testConfig(server.URL)
		cfg.UpdateURL = server.URL + "/api/v1/update"
		a := newWiringAgent(t, cfg, transport.New(server.Client()), nil)
		a.collector = fakeCollector{snapshot: snap}
		if err := a.sendTelemetry(context.Background()); err != nil {
			t.Fatalf("sendTelemetry: %v", err)
		}
		assertCapPayload(t, received, 26, true, 51, true)
	})

	t.Run("unified_full_endpoint_lists", func(t *testing.T) {
		cfg := wiringConfig("http://127.0.0.1:1", config.ProfileUnified)
		cfg.Mode = config.ModeFull
		a := newWiringAgent(t, cfg, transport.New(nil), nil)
		a.collector = fakeCollector{snapshot: snap}
		sender := &wiringSender{}
		a.guardOutbox = outbox.New(sender, nil, testLogger())
		if err := a.sendGuardTelemetry(context.Background()); err != nil {
			t.Fatalf("sendGuardTelemetry: %v", err)
		}
		if err := a.guardOutbox.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		events := sender.decoded(t)
		if len(events) != 1 {
			t.Fatalf("queued %d events, want 1", len(events))
		}
		assertCapPayload(t, events[0], 26, true, 51, true)
	})

	t.Run("unified_sensor_only_omits_lists_and_counts", func(t *testing.T) {
		cfg := wiringConfig("http://127.0.0.1:1", config.ProfileUnified)
		cfg.Mode = config.ModeSensor
		a := newWiringAgent(t, cfg, transport.New(nil), nil)
		a.collector = fakeCollector{snapshot: snap}
		sender := &wiringSender{}
		a.guardOutbox = outbox.New(sender, nil, testLogger())
		if err := a.sendGuardTelemetry(context.Background()); err != nil {
			t.Fatalf("sendGuardTelemetry: %v", err)
		}
		if err := a.guardOutbox.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		events := sender.decoded(t)
		if len(events) != 1 {
			t.Fatalf("queued %d events, want 1", len(events))
		}
		payload := events[0]
		for _, key := range []string{
			"processes", "network_flows",
			"processes_total", "processes_truncated", "flows_total", "flows_truncated",
		} {
			if _, ok := payload[key]; ok {
				t.Errorf("%s must be omitted when EndpointEnabled=false: %v", key, payload)
			}
		}
	})
}

func proposedCapSnapshot(t *testing.T) telemetry.Snapshot {
	t.Helper()
	processes := make([]telemetry.Process, 25)
	for i := range processes {
		processes[i] = telemetry.Process{Name: "proc", PID: i + 1}
	}
	flows := make([]telemetry.Flow, 50)
	for i := range flows {
		flows[i] = telemetry.Flow{LocalAddr: "127.0.0.1:1", RemoteAddr: "203.0.113.1:443", Status: "ESTABLISHED"}
	}
	snap := telemetry.Snapshot{Processes: processes, NetworkFlows: flows}
	rv := reflect.ValueOf(&snap).Elem()
	type fieldSpec struct {
		name    string
		intVal  int64
		boolVal bool
		isInt   bool
	}
	specs := []fieldSpec{
		{name: "ProcessesTotal", intVal: 26, isInt: true},
		{name: "ProcessesTruncated", boolVal: true},
		{name: "FlowsTotal", intVal: 51, isInt: true},
		{name: "FlowsTruncated", boolVal: true},
	}
	var missing []string
	for _, spec := range specs {
		field := rv.FieldByName(spec.name)
		if !field.IsValid() {
			missing = append(missing, spec.name)
			continue
		}
		setProposedCapField(t, spec.name, field, spec.intVal, spec.boolVal)
	}
	if len(missing) > 0 {
		if os.Getenv(telemetryCapContractRequiredEnv) == "1" {
			t.Fatalf("telemetry.Snapshot is missing proposed fields %v; proposal is not implemented", missing)
		}
		t.Skipf("telemetry.Snapshot is missing proposed fields %v; proposal is not implemented (contract in docs/benchmarks/5.0/sensor-inventory.md §12.5)", missing)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	assertCapPayload(t, payload, 26, true, 51, true)
	return snap
}

func setProposedCapField(t *testing.T, name string, field reflect.Value, intVal int64, boolVal bool) {
	t.Helper()
	target := field
	if target.Kind() == reflect.Pointer {
		if target.IsNil() {
			target.Set(reflect.New(target.Type().Elem()))
		}
		target = target.Elem()
	}
	switch target.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		target.SetInt(intVal)
	case reflect.Bool:
		target.SetBool(boolVal)
	default:
		t.Fatalf("telemetry.Snapshot.%s has unsupported kind %s; contract expects integer/boolean or pointer", name, target.Kind())
	}
}

func assertCapPayload(t *testing.T, payload map[string]any, processesTotal float64, processesTruncated bool, flowsTotal float64, flowsTruncated bool) {
	t.Helper()
	if payload == nil {
		t.Fatal("payload missing")
	}
	wantNumber := map[string]float64{"processes_total": processesTotal, "flows_total": flowsTotal}
	for key, want := range wantNumber {
		got, ok := payload[key].(float64)
		if !ok || got != want {
			t.Errorf("%s = %v (%T), want %v", key, payload[key], payload[key], want)
		}
	}
	wantBool := map[string]bool{"processes_truncated": processesTruncated, "flows_truncated": flowsTruncated}
	for key, want := range wantBool {
		got, ok := payload[key].(bool)
		if !ok || got != want {
			t.Errorf("%s = %v (%T), want %v", key, payload[key], payload[key], want)
		}
	}
	processes, ok := payload["processes"].([]any)
	if !ok || len(processes) != 25 {
		t.Errorf("processes = %v (%T), want 25 entries", payload["processes"], payload["processes"])
	}
	flows, ok := payload["network_flows"].([]any)
	if !ok || len(flows) != 50 {
		t.Errorf("network_flows = %v (%T), want 50 entries", payload["network_flows"], payload["network_flows"])
	}
	for _, nestedKey := range []string{"sensor", "capabilities"} {
		nested, ok := payload[nestedKey].(map[string]any)
		if !ok {
			continue
		}
		for _, key := range []string{"processes_total", "processes_truncated", "flows_total", "flows_truncated"} {
			if _, exists := nested[key]; exists {
				t.Errorf("%s must be top-level, not inside %s", key, nestedKey)
			}
		}
	}
}
