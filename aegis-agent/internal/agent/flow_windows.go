//go:build windows

package agent

import (
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

// pollFlowsOnce folds the TCP owner table into the flow table. ETW
// connection events enrich owner identity by destination (see
// emitGuardEvent); the tuples themselves come from this table.
func (a *Agent) pollFlowsOnce(now time.Time) {
	records, err := flow.FetchTCPTableRecords()
	if err != nil {
		a.log.Debug("poll tabella TCP non disponibile", "error", err)
		return
	}
	a.flowTable.ObserveSnapshot(records, now, 5*time.Second)
}

// pollResolverLog: no managed resolver log is read on Windows.
func (a *Agent) pollResolverLog(now time.Time) {}
