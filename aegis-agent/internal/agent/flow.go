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
	a.flowMu.Lock()
	if a.flowTable != nil {
		a.flowMu.Unlock()
		return
	}
	capacity, rate := flow.CapEndpoint, flow.RateEndpoint
	switch {
	case a.cfg.Profile == config.ProfileRouter:
		capacity, rate = flow.CapRouter, flow.RateRouter
	case a.cfg.Mode == config.ModeSensor:
		capacity, rate = flow.CapServer, flow.RateServer
	}
	ch := make(chan flow.Record, 8192)
	table := flow.NewTable(capacity, func(rec flow.Record) {
		select {
		case ch <- rec:
		default:
			a.flowDropped.Add(1)
		}
	})
	table.SetSampler(flow.NewSampler(rate))
	a.flowCh = ch
	a.flowTable = table
	a.flowMu.Unlock()
	go a.runFlowSender(ctx)
	go a.runFlowLoop(ctx)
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
			if a.guardOutbox != nil {
				// The outbox already batches and spools; every profile uses the
				// same S6 budget and delivery path instead of direct PostJSON.
				a.emitSensorEvent(ev)
				continue
			}
			allowed, sampling := a.admitSensorEvent(ev.EventType, sensorEventSize(ev))
			if !allowed {
				continue
			}
			if sampling != "" {
				ev.Sampling = sampling
			}
			batch = append(batch, ev)
			if len(batch) >= 100 {
				flush()
			}
		}
	}
}

func (a *Agent) runFlowLoop(ctx context.Context) {
	table := a.flowTableRef()
	sensor, pushStarted := flow.StartSources(ctx, table)
	a.log.Info("flow producer avviato", "flow_sensor", sensor, "push_source", pushStarted,
		"cap", table.Stats().Active)
	a.setSensorField("flow_sensor", sensor)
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
			table.Tick(now)
		case now := <-poll.C:
			if !pushStarted {
				a.pollFlowsOnce(now)
			}
		}
	}
}
