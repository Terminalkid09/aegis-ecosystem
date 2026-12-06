//go:build !windows

package telemetry

// Su Linux il parent si legge da /proc/<pid>/stat in modo economico, per
// processo: non serve una mappa anticipata come su Windows.
func parentPIDs() map[int32]int32 { return nil }
