//go:build linux

package telemetry

import (
	"context"
	"testing"
)

func TestEnrichProcessesFillsParentPID(t *testing.T) {
	snap := Snapshot{}
	enrichProcesses(context.Background(), &snap)
	if len(snap.Processes) == 0 {
		t.Skip("no readable processes in this environment")
	}
	for _, p := range snap.Processes {
		if p.PID != 1 && p.ParentPID > 0 {
			return
		}
	}
	t.Fatalf("no process carries a parent pid: %+v", snap.Processes)
}
