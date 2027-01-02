package agent

import (
	"errors"
	"os"
	"strings"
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

// resolverLogFile returns the configured resolver query log path. An explicit
// config value wins over the platform default; off/none/disabled (and an
// empty platform default) disable DNS log correlation.
func (a *Agent) resolverLogFile() string {
	path := strings.TrimSpace(resolverLogPath)
	if v := strings.TrimSpace(a.cfg.ResolverLog); v != "" {
		path = v
	}
	switch strings.ToLower(path) {
	case "", "off", "none", "disabled":
		return ""
	}
	return path
}

// pollResolverLog tails the managed resolver query log through the inode-bound
// flow tailer and hands new client/qname pairs to the flow table. Platforms
// without a managed resolver log leave resolverLogPath empty.
func (a *Agent) pollResolverLog(now time.Time) {
	path := a.resolverLogFile()
	if path == "" {
		return
	}
	queries, skipped, err := flow.TailResolverLog(path, &a.flowDNSState)
	if skipped > 0 && a.log != nil {
		a.log.Debug("resolver log: linee troppo lunghe ignorate", "skipped", skipped)
	}
	// TailResolverLog returns complete queries parsed before a read error; adopt
	// them before returning so the advanced cursor cannot lose them.
	if table := a.flowTableRef(); table != nil {
		for _, q := range queries {
			table.ObserveDNS(q.ClientIP, q.Qname, now)
		}
	}
	if err != nil {
		if a.log != nil && !errors.Is(err, os.ErrNotExist) {
			a.log.Debug("resolver log non disponibile", "error", err)
		}
		return
	}
}
