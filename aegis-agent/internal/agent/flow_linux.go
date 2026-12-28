//go:build linux

package agent

import (
	"bufio"
	"os"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

const resolverLogPath = "/var/log/dnsmasq.log"

// pollFlowsOnce folds one /proc snapshot into the table. The resolver
// log is polled separately so router DNS correlation still runs while
// the push source (conntrack or AF_PACKET) is active.
func (a *Agent) pollFlowsOnce(now time.Time) {
	if _, err := flow.PollProcOnce(os.ReadFile, a.flowTable, now, 5*time.Second); err != nil {
		a.log.Debug("poll flussi /proc non disponibile", "error", err)
	}
}

// pollResolverLog adopts new dnsmasq query lines (R4 router source).
func (a *Agent) pollResolverLog(now time.Time) {
	f, err := os.Open(resolverLogPath)
	if err != nil {
		return // no managed resolver on this host: nothing to adopt
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return
	}
	if info.Size() < a.flowDNSOff {
		a.flowDNSOff = 0 // rotated
	}
	if _, err := f.Seek(a.flowDNSOff, 0); err != nil {
		return
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 4096), 64*1024)
	for scanner.Scan() {
		a.flowDNSOff += int64(len(scanner.Bytes()) + 1)
		if clientIP, qname, ok := flow.ParseResolverLogLine(scanner.Text()); ok {
			a.flowTable.ObserveDNS(clientIP, qname, now)
		}
	}
}
