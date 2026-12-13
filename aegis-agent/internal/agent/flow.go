package agent

import (
	"context"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

// startFlowProducer builds the bounded flow table for this host
// profile and starts the sender and tick/poll loops. Emission goes
// through a buffered channel: the table never performs network I/O
// while holding its lock, and a full channel drops counted, not silent.
func (a *Agent) startFlowProducer(ctx context.Context) {
	capacity, rate := flow.CapEndpoint, flow.RateEndpoint
	switch {
	case a.cfg.Profile == config.ProfileRouter:
		capacity, rate = flow.CapRouter, flow.RateRouter
	case a.cfg.Mode == config.ModeSensor:
		capacity, rate = flow.CapServer, flow.RateServer
	}
	a.flowCh = make(chan flow.Record, 8192)
	a.flowTable = flow.NewTable(capacity, func(rec flow.Record) {
		select {
		case a.flowCh <- rec:
		default:
			a.flowDropped.Add(1)
		}
	})
	a.flowTable.SetSampler(flow.NewSampler(rate))
	go a.runFlowSender(ctx)
	go a.runFlowLoop(ctx)
}

func (a *Agent) runFlowSender(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case rec := <-a.flowCh:
			ev := rec.ToEvent(a.client.AgentID, a.cfg.DeviceName, config.OSName(), a.cfg.Version, time.Now().UTC())
			if a.cfg.EndpointEnabled() && a.guardOutbox != nil {
				if err := a.enqueueGuard(ev); err != nil {
					a.log.Warn("invio NETWORK_FLOW (outbox) fallito", "error", err)
				}
				continue
			}
			if err := a.client.PostJSON(ctx, a.cfg.ReportURL, ev, nil); err != nil {
				a.log.Warn("invio NETWORK_FLOW fallito", "error", err)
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
	for {
		select {
		case <-ctx.Done():
			if dropped := a.flowDropped.Load(); dropped > 0 {
				a.log.Warn("flow records scartati per canale pieno", "dropped", dropped)
			}
			return
		case now := <-tick.C:
			a.flowTable.Tick(now)
		case now := <-poll.C:
			if !pushStarted {
				a.pollFlowsOnce(now)
			}
		}
	}
}
