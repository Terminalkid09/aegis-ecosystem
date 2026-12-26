//go:build !linux && !windows

package flow

import "context"

// StartSources: no flow source is implemented on this platform.
// The agent reports sensor=proc with zero records rather than
// pretending a source exists (declared degradation).
func StartSources(ctx context.Context, table *Table) (string, bool) {
	return StartSourcesWithOptions(ctx, table, SourceOptions{})
}

// StartSourcesWithOptions: no source on this platform (declared).
func StartSourcesWithOptions(ctx context.Context, table *Table, opts SourceOptions) (string, bool) {
	table.SetSensor(SensorProc)
	table.SetSourceStatus("degraded", "unsupported_platform", "", "unavailable")
	return SensorProc, false
}
