//go:build linux

package agent

import (
	"os"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

var resolverLogPath = "/var/log/dnsmasq.log"

// pollFlowsOnce folds one /proc snapshot into the table. The resolver
// log is polled separately by pollFlows so router DNS correlation still
// runs while a push source (conntrack or AF_PACKET) is active.
func (a *Agent) pollFlowsOnce(now time.Time) {
	table := a.flowTableRef()
	if table == nil {
		return
	}
	if _, err := flow.PollProcOnce(os.ReadFile, table, now, 5*time.Second); err != nil {
		a.log.Debug("poll flussi /proc non disponibile", "error", err)
	}
}
