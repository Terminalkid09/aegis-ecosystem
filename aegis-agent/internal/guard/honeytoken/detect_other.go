//go:build !linux && !windows

package honeytoken

import "log/slog"

func newDetector(sink *Manager, log *slog.Logger) detector { return &noneDetector{} }
