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
	capacity, rate, queue := flow.CapEndpoint, flow.RateEndpoint, 4096
	switch {
	case a.cfg.Profile == config.ProfileRouter:
		capacity, rate, queue = flow.CapRouter, flow.RateRouter, 1024
	case a.cfg.Mode == config.ModeSensor:
		capacity, rate, queue = flow.CapServer, flow.RateServer, 8192
	}
	ch := make(chan flow.Record, queue)
	table := flow.NewTable(capacity, func(rec flow.Record) {
		select {
		case ch <- rec:
		default:
			a.flowDropped.Add(1)
		}
	})
	table.SetSampler(flow.NewSampler(rate))
	table.SetLocalIPs(flow.DiscoverLocalIPs())
	table.SetTransitEnabled(a.cfg.Profile == config.ProfileRouter)
	table.SetRealtime(realtimeOptionsFromConfig(a.cfg))
	if a.guardETW != nil {
		a.flowETWConsumer.Store(flow.NewETWLineConsumer(table))
	}
	a.flowCh = ch
	a.flowTable = table
	a.flowMu.Unlock()
	go a.runFlowSender(ctx)
	go a.runFlowLoop(ctx)
}

// realtimeOptionsFromConfig maps operator settings to the flow table's
// near-real-time snapshot cadence. Zero or negative values disable that part.
func realtimeOptionsFromConfig(cfg config.Config) flow.RealtimeOptions {
	return flow.RealtimeOptions{
		OpenAfter:   cfg.FlowOpenEmitAfter,
		UpdateEvery: cfg.FlowUpdateInterval,
	}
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
	ownerPoll := time.NewTicker(2 * time.Second)
	defer ownerPoll.Stop()
	lastLocalIPs := time.Now()
	for {
		select {
		case <-ctx.Done():
			if dropped := a.flowDropped.Load(); dropped > 0 {
				a.log.Warn("flow records scartati per canale pieno", "dropped", dropped)
			}
			return
		case now := <-tick.C:
			table.Tick(now)
			if now.Sub(lastLocalIPs) >= 30*time.Second {
				table.SetLocalIPs(flow.DiscoverLocalIPs())
				lastLocalIPs = now
			}
		case now := <-poll.C:
			a.pollFlows(now, pushStarted)
		case <-ownerPoll.C:
			if index := scanFlowSocketOwners(); len(index) > 0 {
				table.EnrichOwners(index)
			}
		}
	}
}
