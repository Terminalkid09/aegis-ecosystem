package agent

import (
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

func TestHandleETWNetworkDataFeedsFlowTable(t *testing.T) {
	a := &Agent{}
	// Before the flow producer stores a consumer, incoming lines are ignored
	// without panicking and without inventing stats.
	a.handleETWNetworkData(`{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"10.0.0.5","sport":50000,"daddr":"10.0.0.6","dport":443}`)

	a.flowTable = flow.NewTable(8, func(flow.Record) {})
	consumer := flow.NewETWLineConsumer(a.flowTable)
	a.flowETWConsumer.Store(consumer)
	a.handleETWNetworkData(`{"event_type":"NETWORK_DATA","etw_id":42,"pid":10,"saddr":"10.0.0.5","sport":50000,"daddr":"10.0.0.6","dport":53}`)
	a.handleETWNetworkData(`{"event_type":"NETWORK_DATA","etw_id":43,"pid":10,"saddr":"10.0.0.6","sport":53,"daddr":"10.0.0.5","dport":50000}`)
	a.handleETWNetworkData(`bad`)

	stats := consumer.Stats()
	if stats.Lines != 3 || stats.Mapped != 2 || stats.Rejected != 1 {
		t.Fatalf("consumer stats = %+v, want lines=3 mapped=2 rejected=1", stats)
	}
	if got := a.flowTable.Stats().Active; got != 1 {
		t.Fatalf("flow table active = %d, want 1 merged UDP flow", got)
	}
	state := a.sensorState()
	if state["flow_etw_lines"] != int64(3) || state["flow_etw_mapped"] != int64(2) || state["flow_etw_rejected"] != int64(1) {
		t.Fatalf("heartbeat ETW fields = lines %v mapped %v rejected %v", state["flow_etw_lines"], state["flow_etw_mapped"], state["flow_etw_rejected"])
	}
	if state["flow_source_dropped"] != int64(0) {
		t.Fatalf("flow_source_dropped = %v, want 0", state["flow_source_dropped"])
	}
}

func TestFlowETWConsumerNotExposedWhenAbsent(t *testing.T) {
	a := &Agent{flowTable: flow.NewTable(4, func(flow.Record) {})}
	state := a.sensorState()
	for _, key := range []string{"flow_etw_lines", "flow_etw_mapped", "flow_etw_rejected"} {
		if _, ok := state[key]; ok {
			t.Fatalf("heartbeat exposes %q without an ETW consumer", key)
		}
	}
}

func TestHandleETWNetworkDataIgnoresBeforeTable(t *testing.T) {
	a := &Agent{}
	a.handleETWNetworkData(`{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"10.0.0.5","sport":50000,"daddr":"10.0.0.6","dport":443}`)
	if a.flowETWConsumer.Load() != nil {
		t.Fatal("consumer unexpectedly created before table")
	}
}
