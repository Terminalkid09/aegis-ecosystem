package agent

import (
	"context"
	"strings"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

// startFlowProducer builds the bounded flow table for this host
// profile and starts the sender and tick/poll loops. Emission goes
// through a buffered channel: the table never performs network I/O
// while holding its lock, and a full channel drops counted, not silent.
func (a *Agent) startFlowProducer(ctx context.Context) {
	capacity, rate, queue := flow.CapEndpoint, flow.RateEndpoint, 4096
	switch {
	case a.cfg.Profile == config.ProfileRouter:
		capacity, rate, queue = flow.CapRouter, flow.RateRouter, 1024
	case a.cfg.Mode == config.ModeSensor:
		capacity, rate, queue = flow.CapServer, flow.RateServer, 8192
	}
	a.flowCh = make(chan flow.Record, queue)
	a.flowTable = flow.NewTable(capacity, func(rec flow.Record) {
		select {
		case a.flowCh <- rec:
		default:
			a.flowDropped.Add(1)
		}
	})
	a.flowTable.SetSampler(flow.NewSampler(rate))
	a.flowTable.SetLocalIPs(flow.DiscoverLocalIPs())
	a.flowTable.SetTransitEnabled(a.cfg.Profile == config.ProfileRouter)
	if a.guardETW != nil {
		a.flowETWConsumer.Store(flow.NewETWLineConsumer(a.flowTable))
	}
	go a.runFlowSender(ctx)
	go a.runFlowLoop(ctx)
}

// handleETWNetworkData is installed on the ETW source before the helper
// starts. It drops lines until the flow producer stores its consumer, then
// passes every NETWORK_DATA line to the flow table.
func (a *Agent) handleETWNetworkData(line string) {
	if consumer := a.flowETWConsumer.Load(); consumer != nil {
		consumer.Line(line, time.Now())
	}
}

func (a *Agent) runFlowSender(ctx context.Context) {
	batchURL := a.cfg.ReportBatchURL
	if batchURL == "" {
		batchURL = strings.TrimRight(a.cfg.ReportURL, "/") + "/batch"
	}
	var batch []event.Event
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := a.client.PostJSON(ctx, batchURL, batch, nil); err != nil {
			a.log.Warn("batch NETWORK_FLOW rifiutato, ripiego sui singoli", "error", err, "count", len(batch))
			for _, ev := range batch {
				if err := a.client.PostJSON(ctx, a.cfg.ReportURL, ev, nil); err != nil {
					a.log.Warn("invio NETWORK_FLOW fallito", "error", err)
				}
			}
		}
		batch = batch[:0]
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case <-ticker.C:
			flush()
		case rec := <-a.flowCh:
			ev := rec.ToEvent(a.client.AgentID, a.cfg.DeviceName, config.OSName(), a.cfg.Version, time.Now().UTC())
			if a.cfg.EndpointEnabled() && a.guardOutbox != nil {
				// The outbox already batches and spools; stay out of its way.
				if err := a.enqueueGuard(ev); err != nil {
					a.log.Warn("invio NETWORK_FLOW (outbox) fallito", "error", err)
				}
				continue
			}
			batch = append(batch, ev)
			if len(batch) >= 100 {
				flush()
			}
		}
	}
}

func (a *Agent) runFlowLoop(ctx context.Context) {
	sensor, pushStarted := flow.StartSources(ctx, a.flowTable)
	a.log.Info("flow producer avviato", "flow_sensor", sensor, "push_source", pushStarted,
		"cap", a.flowTable.Stats().Active)
	if snap := a.sensorSnapshot(); snap != nil {
		snap["flow_sensor"] = sensor
		a.setSensorSummary(snap)
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	poll := time.NewTicker(5 * time.Second)
	defer poll.Stop()
	lastLocalIPs := time.Now()
	for {
		select {
		case <-ctx.Done():
			if dropped := a.flowDropped.Load(); dropped > 0 {
				a.log.Warn("flow records scartati per canale pieno", "dropped", dropped)
			}
			return
		case now := <-tick.C:
			a.flowTable.Tick(now)
			if now.Sub(lastLocalIPs) >= 30*time.Second {
				a.flowTable.SetLocalIPs(flow.DiscoverLocalIPs())
				lastLocalIPs = now
			}
		case now := <-poll.C:
			a.pollFlows(now, pushStarted)
		}
	}
}
