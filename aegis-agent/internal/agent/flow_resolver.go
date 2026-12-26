package agent

import (
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

// pollFlows runs the 5 s flow tick. The polling source is only needed when
// no push source started; the resolver log is independent of the flow source
// and must keep feeding qnames while conntrack or AF_PACKET is active.
func (a *Agent) pollFlows(now time.Time, pushStarted bool) {
	if !pushStarted {
		a.pollFlowsOnce(now)
	}
	a.pollResolverLog(now)
}

// pollResolverLog tails the managed resolver query log through the inode-bound
// flow tailer and hands new client/qname pairs to the flow table. Platforms
// without a managed resolver log leave resolverLogPath empty.
func (a *Agent) pollResolverLog(now time.Time) {
	if resolverLogPath == "" {
		return
	}
	queries, skipped, err := flow.TailResolverLog(resolverLogPath, &a.flowDNSState)
	if err != nil {
		return // no managed resolver on this host: nothing to adopt
	}
	if skipped > 0 && a.log != nil {
		a.log.Debug("resolver log: linee troppo lunghe ignorate", "skipped", skipped)
	}
	if a.flowTable == nil {
		return
	}
	for _, q := range queries {
		a.flowTable.ObserveDNS(q.ClientIP, q.Qname, now)
	}
}
