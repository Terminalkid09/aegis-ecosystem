//go:build !linux && !windows

package agent

import "time"

// pollFlowsOnce: no flow source on this platform (declared).
func (a *Agent) pollFlowsOnce(now time.Time) {}
