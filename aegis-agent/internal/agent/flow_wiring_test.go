package agent

import (
	"context"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/outbox"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/kernel"
)

func TestFlowStartupPreservesSensorFailureSummary(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	a := &Agent{
		cfg:         cfg,
		client:      nil,
		log:         testLogger(),
		guardOutbox: outbox.New(&wiringSender{}, nil, testLogger()),
		sensorSummary: map[string]any{
			"mode":                  kernel.SensorFallback,
			"last_error":            "ebpf: boom",
			"sensor_start_failures": 1,
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Guard collectors may emit events while the flow table starts; the
	// startup assignment and the per-field summary update must be safe.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			a.emitGuardEvent(event.Event{
				EventType: "CONNECTION_ESTABLISHED",
				PID:       42,
				NetworkFlows: []map[string]any{
					{"remote": "192.0.2.1:443"},
				},
			})
		}
	}()
	a.startFlowProducer(ctx)
	<-done

	deadline := time.Now().Add(2 * time.Second)
	for {
		snap := a.sensorSnapshot()
		if snap != nil && snap["flow_sensor"] != nil {
			if snap["last_error"] != "ebpf: boom" || snap["sensor_start_failures"] != 1 {
				t.Fatalf("flow startup overwrote failure summary: %+v", snap)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("flow_sensor not annotated in summary: %+v", snap)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A second call must not replace the live flow table or its channel.
	beforeTable := a.flowTableRef()
	beforeCh := a.flowCh
	a.startFlowProducer(ctx)
	if a.flowTableRef() != beforeTable || a.flowCh != beforeCh {
		t.Fatal("startFlowProducer replaced an already running producer")
	}
}
