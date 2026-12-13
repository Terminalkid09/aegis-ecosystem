//go:build !linux && !windows

package flow

import "context"

// StartSources: no flow source is implemented on this platform.
// The agent reports sensor=proc with zero records rather than
// pretending a source exists (declared degradation).
func StartSources(ctx context.Context, table *Table) (string, bool) {
	table.SetSensor(SensorProc)
	return SensorProc, false
}
