//go:build linux

package agent

import (
	"os"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

const resolverLogPath = "/var/log/dnsmasq.log"

// pollFlowsOnce folds one /proc snapshot into the table and adopts
// any new resolver-log qnames (R4 router source). Both degrade
// loudly in the log once per failure, never silently.
func (a *Agent) pollFlowsOnce(now time.Time) {
	if _, err := flow.PollProcOnce(os.ReadFile, a.flowTable, now, 5*time.Second); err != nil {
		a.log.Debug("poll flussi /proc non disponibile", "error", err)
	}
	a.pollResolverLog(now)
}

func (a *Agent) pollResolverLog(now time.Time) {
	queries, skipped, err := flow.TailResolverLog(resolverLogPath, &a.flowDNSState)
	if err != nil {
		return // no managed resolver on this host: nothing to adopt
	}
	if skipped > 0 {
		a.log.Debug("resolver log: linee troppo lunghe ignorate", "skipped", skipped)
	}
	for _, q := range queries {
		a.flowTable.ObserveDNS(q.ClientIP, q.Qname, now)
	}
}
