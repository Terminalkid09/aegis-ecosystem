//go:build !linux && !windows

package monitor

func sessionID(pid int32) string { return "unknown" }
