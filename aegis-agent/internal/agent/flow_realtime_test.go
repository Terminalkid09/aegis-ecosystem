package agent

import (
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

func TestRealtimeOptionsFromConfig(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.FlowOpenEmitAfter = 5 * time.Second
	cfg.FlowUpdateInterval = 30 * time.Second
	got := realtimeOptionsFromConfig(cfg)
	want := flow.RealtimeOptions{OpenAfter: 5 * time.Second, UpdateEvery: 30 * time.Second}
	if got != want {
		t.Fatalf("realtime options = %+v, want %+v", got, want)
	}
	cfg.FlowOpenEmitAfter = -time.Second
	cfg.FlowUpdateInterval = 0
	got = realtimeOptionsFromConfig(cfg)
	if got.OpenAfter >= 0 || got.UpdateEvery != 0 {
		t.Fatalf("disabled realtime options = %+v", got)
	}
}
