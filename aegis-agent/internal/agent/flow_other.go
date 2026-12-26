//go:build !linux && !windows

package agent

import "time"

// pollFlowsOnce: no flow source on this platform (declared).
func (a *Agent) pollFlowsOnce(now time.Time) {}

// pollResolverLog: no managed resolver log on this platform.
func (a *Agent) pollResolverLog(now time.Time) {}
