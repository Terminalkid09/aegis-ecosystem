//go:build linux || windows

package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

// TestCollectorSnapshotListCaps covers today's bounded lists. It does not claim
// the cap visibility fields exist: those are checked by the opt-in contract test
// below once implementations land.
func TestCollectorSnapshotListCaps(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := NewCollector().Collect(ctx)
	if err != nil {
		t.Skipf("collector unavailable in this environment: %v", err)
	}
	if len(snap.Processes) > maxProcessesWireEntries {
		t.Fatalf("processes = %d entries, cap is %d", len(snap.Processes), maxProcessesWireEntries)
	}
	if len(snap.NetworkFlows) > maxFlowsWireEntries {
		t.Fatalf("network_flows = %d entries, cap is %d", len(snap.NetworkFlows), maxFlowsWireEntries)
	}
	if snap.Processes == nil || snap.NetworkFlows == nil {
		t.Fatal("collector lists must be non-nil arrays")
	}
}

// TestCollectorTelemetryCapWireContract is a ready-to-activate acceptance
// contract. Until Snapshot carries the four proposed fields it skips. When the
// fields are implemented it validates the collected JSON automatically; set
// AEGIS_TELEMETRY_CAP_CONTRACT_REQUIRED=1 to turn the skip into a failure.
func TestCollectorTelemetryCapWireContract(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := NewCollector().Collect(ctx)
	if err != nil {
		t.Skipf("collector unavailable in this environment: %v", err)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	required := os.Getenv("AEGIS_TELEMETRY_CAP_CONTRACT_REQUIRED") == "1"
	anyPresent := false
	for _, key := range []string{"processes_total", "processes_truncated", "flows_total", "flows_truncated"} {
		if _, ok := payload[key]; ok {
			anyPresent = true
			break
		}
	}
	if !anyPresent {
		if required {
			t.Fatal("planned telemetry cap fields are missing from Snapshot JSON; proposal is not implemented")
		}
		t.Skip("telemetry cap fields are not implemented yet; contract in docs/benchmarks/5.0/sensor-inventory.md §12.5")
	}
	if err := validateCollectedCapPair(payload, "processes", len(snap.Processes)); err != nil {
		t.Errorf("processes cap wire: %v", err)
	}
	if err := validateCollectedCapPair(payload, "flows", len(snap.NetworkFlows)); err != nil {
		t.Errorf("flows cap wire: %v", err)
	}
}

func validateCollectedCapPair(payload map[string]any, prefix string, listLen int) error {
	totalKey := prefix + "_total"
	truncatedKey := prefix + "_truncated"
	totalRaw, hasTotal := payload[totalKey]
	truncatedRaw, hasTruncated := payload[truncatedKey]
	if !hasTotal && !hasTruncated {
		if listLen != 0 {
			return fmt.Errorf("%s list has %d entries but count fields are absent", prefix, listLen)
		}
		return nil
	}
	if hasTotal != hasTruncated {
		return fmt.Errorf("%s and %s must be present together", totalKey, truncatedKey)
	}
	totalNumber, ok := totalRaw.(float64)
	if !ok || totalNumber < 0 || totalNumber != float64(int64(totalNumber)) {
		return fmt.Errorf("%s = %v (%T), want non-negative integer", totalKey, totalRaw, totalRaw)
	}
	truncated, ok := truncatedRaw.(bool)
	if !ok {
		return fmt.Errorf("%s = %v (%T), want bool", truncatedKey, truncatedRaw, truncatedRaw)
	}
	total := int64(totalNumber)
	cap := int64(maxProcessesWireEntries)
	if prefix == "flows" {
		cap = maxFlowsWireEntries
	}
	if int64(listLen) > total {
		return fmt.Errorf("%s list len %d exceeds total %d", prefix, listLen, total)
	}
	wantLen := total
	if wantLen > cap {
		wantLen = cap
	}
	if int64(listLen) != wantLen {
		return fmt.Errorf("%s list len %d, want %d (total %d, cap %d)", prefix, listLen, wantLen, total, cap)
	}
	if truncated != (total > cap) {
		return fmt.Errorf("%s=%v, want %v (total %d, cap %d)", truncatedKey, truncated, total > cap, total, cap)
	}
	return nil
}
