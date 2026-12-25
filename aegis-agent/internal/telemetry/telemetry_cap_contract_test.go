package telemetry

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

//go:embed testdata/telemetry_cap_contract.json
var capContractFixtureJSON []byte

// This file locks the proposed telemetry-cap wire contract. The fields are not
// implemented on Snapshot or METRICS_REPORT yet; see
// docs/benchmarks/5.0/sensor-inventory.md §12.5. The fixture and validator let
// WS-S, WS-A and WS-U share the same boundary cases before implementation.
const (
	capContractSchema       = "aegis-telemetry-cap-contract-v1"
	maxProcessesWireEntries = 25
	maxFlowsWireEntries     = 50
)

type capContractCase struct {
	Name      string              `json:"name"`
	Reason    string              `json:"reason"`
	Processes capContractListCase `json:"processes"`
	Flows     capContractListCase `json:"flows"`
}

type capContractListCase struct {
	Present   *bool           `json:"present"`
	Len       *int            `json:"len"`
	Total     json.RawMessage `json:"total"`
	Truncated json.RawMessage `json:"truncated"`
}

type capContractFixture struct {
	Schema string            `json:"schema"`
	Status string            `json:"status"`
	Scope  string            `json:"scope"`
	Caps   map[string]int    `json:"caps"`
	Fields []string          `json:"fields"`
	Valid  []capContractCase `json:"valid"`
	Bad    []capContractCase `json:"invalid"`
}

func TestTelemetryCapContractFixtures(t *testing.T) {
	var fixture capContractFixture
	if err := json.Unmarshal(capContractFixtureJSON, &fixture); err != nil {
		t.Fatalf("cap contract fixture: %v", err)
	}
	if fixture.Schema != capContractSchema {
		t.Fatalf("schema = %q, want %q", fixture.Schema, capContractSchema)
	}
	if fixture.Status != "proposed-not-implemented" {
		t.Fatalf("status = %q, want proposed-not-implemented", fixture.Status)
	}
	if fixture.Caps["processes"] != maxProcessesWireEntries || fixture.Caps["network_flows"] != maxFlowsWireEntries {
		t.Fatalf("caps = %v, want processes=%d network_flows=%d", fixture.Caps, maxProcessesWireEntries, maxFlowsWireEntries)
	}
	wantFields := []string{"processes_total", "processes_truncated", "flows_total", "flows_truncated"}
	if strings.Join(fixture.Fields, ",") != strings.Join(wantFields, ",") {
		t.Fatalf("fields = %v, want %v", fixture.Fields, wantFields)
	}
	if len(fixture.Valid) == 0 || len(fixture.Bad) == 0 {
		t.Fatal("fixture needs both valid and invalid cases")
	}
	for _, tc := range fixture.Valid {
		if err := validateCapContractCase(tc); err != nil {
			t.Errorf("valid case %s rejected: %v", tc.Name, err)
		}
	}
	for _, tc := range fixture.Bad {
		if err := validateCapContractCase(tc); err == nil {
			t.Errorf("invalid case %s accepted; want rejection (%s)", tc.Name, tc.Reason)
		}
	}
}

func validateCapContractCase(tc capContractCase) error {
	if err := validateCapContractList("processes", tc.Processes, maxProcessesWireEntries); err != nil {
		return err
	}
	return validateCapContractList("network_flows", tc.Flows, maxFlowsWireEntries)
}

func validateCapContractList(name string, spec capContractListCase, cap int) error {
	if spec.Present == nil {
		return fmt.Errorf("%s.present is required", name)
	}
	hasTotal := len(spec.Total) > 0
	hasTruncated := len(spec.Truncated) > 0
	if !*spec.Present {
		if spec.Len != nil {
			return fmt.Errorf("%s.len must be omitted when present=false", name)
		}
		if hasTotal || hasTruncated {
			return fmt.Errorf("%s count fields must be omitted when the list is omitted", name)
		}
		return nil
	}
	if spec.Len == nil {
		return fmt.Errorf("%s.len is required when present=true", name)
	}
	length := *spec.Len
	if length < 0 || length > cap {
		return fmt.Errorf("%s.len=%d is outside [0,%d]", name, length, cap)
	}
	if !hasTotal && !hasTruncated {
		if length != 0 {
			return fmt.Errorf("%s has %d entries but no count fields; unknowns are allowed only for an empty list", name, length)
		}
		return nil
	}
	if hasTotal != hasTruncated {
		return fmt.Errorf("%s_total and truncated must be present together", name)
	}
	total, err := strictNonNegativeInt(spec.Total)
	if err != nil {
		return fmt.Errorf("%s_total: %w", name, err)
	}
	truncated, err := strictBool(spec.Truncated)
	if err != nil {
		return fmt.Errorf("%s truncated: %w", name, err)
	}
	if int64(length) > total {
		return fmt.Errorf("%s.len=%d exceeds total=%d", name, length, total)
	}
	wantLength := int64(cap)
	if total < wantLength {
		wantLength = total
	}
	if int64(length) != wantLength {
		return fmt.Errorf("%s.len=%d, want min(total=%d, cap=%d)=%d", name, length, total, cap, wantLength)
	}
	wantTruncated := total > int64(cap)
	if truncated != wantTruncated {
		return fmt.Errorf("%s truncated=%v, want %v for total=%d cap=%d", name, truncated, wantTruncated, total, cap)
	}
	return nil
}

func strictNonNegativeInt(raw json.RawMessage) (int64, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return 0, err
	}
	number, ok := decoded.(json.Number)
	if !ok {
		return 0, fmt.Errorf("want integer, got %T", decoded)
	}
	value, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("want integer, got %s", number)
	}
	if value < 0 {
		return 0, fmt.Errorf("must be >= 0, got %d", value)
	}
	return value, nil
}

func strictBool(raw json.RawMessage) (bool, error) {
	var value bool
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return false, err
	}
	value, ok := decoded.(bool)
	if !ok {
		return false, fmt.Errorf("want boolean, got %T", decoded)
	}
	return value, nil
}
