//go:build windows

package agent

import (
	"strings"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

// Windows has no managed resolver-log source.
var resolverLogPath = ""

// etwDegradedReason converts the ETW supervisor's last reason into the
// heartbeat reason code. It is never empty: a missing helper or stream must
// not look like a healthy source.
func etwDegradedReason(last string) string {
	last = strings.TrimSpace(last)
	if last == "" {
		return "etw_unavailable"
	}
	last = strings.ReplaceAll(strings.ReplaceAll(last, "-", "_"), " ", "_")
	return "etw_" + last
}

// applyWindowsFlowSourceStatus selects the Windows flow source. When the ETW
// supervisor is configured and running, ETW is the active source (it carries
// IPv4/IPv6 TCP/UDP tuples) and the TCP owner table poll is skipped to avoid
// duplicate proc records for the same tuple; a stopped helper is degraded and
// falls back to the owner table poll. Without ETW configured, the startup
// proc/ok status set by StartSources is left untouched.
func applyWindowsFlowSourceStatus(table *flow.Table, etwConfigured, etwRunning bool, lastReason string) bool {
	if table == nil || !etwConfigured {
		return false
	}
	if etwRunning {
		table.SetSensor(flow.SensorETW)
		table.SetSourceStatus("ok", "", "", "unavailable")
		return true
	}
	table.SetSensor(flow.SensorProc)
	table.SetSourceStatus("degraded", etwDegradedReason(lastReason), flow.SensorProc, "unavailable")
	return false
}

// pollFlowsOnce folds the TCP owner table into the flow table when ETW is not
// the active producer; while ETW is running the flow table is fed by the
// guard ETW NETWORK_DATA callback. Source health reflects helper lifecycle.
func (a *Agent) pollFlowsOnce(now time.Time) {
	table := a.flowTableRef()
	if table == nil {
		return
	}
	if a.guardETW != nil {
		if applyWindowsFlowSourceStatus(table, true, a.guardETW.Running(), a.guardETW.LastReason()) {
			return
		}
	}
	records, err := flow.FetchTCPTableRecords()
	if err != nil {
		a.log.Debug("poll tabella TCP non disponibile", "error", err)
		return
	}
	table.ObserveSnapshot(records, now, 5*time.Second)
}
