//go:build !linux && !windows

package agent

import "time"

// No managed resolver-log source on this platform.
var resolverLogPath = ""

// pollFlowsOnce: no flow source on this platform (declared).
func (a *Agent) pollFlowsOnce(now time.Time) {}
