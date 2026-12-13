package event

import (
	"encoding/json"
	"testing"
)

// TestNetworkFlowParityLinuxAndWindows is the R1 acceptance test: one flow
// emitted on Linux (conntrack) and one on Windows (ETW) must both validate
// against the same schema, and no field may be required that an OS cannot fill.
//
// The two records differ in `flow_sensor` and in whether an owning process is
// known — that is the honest difference between the platforms, not a schema
// divergence. Everything a consumer reads (5-tuple, direction, state, counters)
// has the same shape on both.
func TestNetworkFlowParityLinuxAndWindows(t *testing.T) {
	linuxFlow := `{
		"agent_id":"a1","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:00Z",
		"schema_version":2,
		"flow_id":"9f2c1e...","src_ip":"10.0.0.5","src_port":51244,
		"dst_ip":"203.0.113.10","dst_port":443,"flow_proto":"tcp",
		"direction":"outbound","flow_state":"closed",
		"flow_bytes":4096,"flow_packets":12,
		"owner_process":"curl","dns_qname":"example.com",
		"flow_sensor":"conntrack","flow_truncated":false
	}`

	windowsFlow := `{
		"agent_id":"a2","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:01Z",
		"schema_version":2,
		"flow_id":"b71d4a...","src_ip":"10.0.0.9","src_port":49812,
		"dst_ip":"198.51.100.7","dst_port":80,"flow_proto":"tcp",
		"direction":"outbound","flow_state":"closed",
		"flow_bytes":1024,"flow_packets":4,
		"flow_sensor":"etw","flow_truncated":false
	}`

	var linux Event
	if err := DecodeStrict([]byte(linuxFlow), &linux); err != nil {
		t.Fatalf("Linux flow rejected: %v", err)
	}
	var windows Event
	if err := DecodeStrict([]byte(windowsFlow), &windows); err != nil {
		t.Fatalf("Windows flow rejected: %v", err)
	}

	// The 5-tuple is the only thing both must always carry.
	for name, ev := range map[string]Event{"linux": linux, "windows": windows} {
		if ev.EventType != "NETWORK_FLOW" {
			t.Fatalf("%s: event_type = %q", name, ev.EventType)
		}
		if ev.SrcIP == "" || ev.DstIP == "" || ev.FlowProto == "" {
			t.Fatalf("%s: 5-tuple incomplete: %+v", name, ev)
		}
		if ev.Direction != "outbound" || ev.FlowState != "closed" {
			t.Fatalf("%s: direction/state = %q/%q", name, ev.Direction, ev.FlowState)
		}
	}

	// The honest platform difference: Windows may not know the owning process.
	if linux.OwnerProcess != "curl" {
		t.Fatalf("linux owner_process = %q, want curl", linux.OwnerProcess)
	}
	if windows.OwnerProcess != "" {
		t.Fatalf("windows owner_process = %q, want empty (unknown)", windows.OwnerProcess)
	}

	// The sensor tag must say which source produced the record.
	if linux.FlowSensor != "conntrack" || windows.FlowSensor != "etw" {
		t.Fatalf("sensor tags = %q / %q", linux.FlowSensor, windows.FlowSensor)
	}
}

// TestNetworkFlowRejectsPayloadFields is the R2 rule enforced at the contract
// level: no payload field may ever appear in a flow record. A producer that
// tries to add one fails here rather than shipping captured content.
func TestNetworkFlowRejectsPayloadFields(t *testing.T) {
	for _, bad := range []string{
		`{"agent_id":"a","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:00Z","payload":"GET / HTTP/1.1"}`,
		`{"agent_id":"a","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:00Z","content_hash":"abc"}`,
		`{"agent_id":"a","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:00Z","tls_plaintext":"..."}`,
	} {
		var ev Event
		if err := DecodeStrict([]byte(bad), &ev); err == nil {
			t.Fatalf("a payload-ish field was accepted: %s", bad)
		}
	}
}

// TestNetworkFlowTruncationIsDeclared keeps the cap honest: a record shortened
// by a limit must say so, so a consumer never mistakes a partial flow for a
// complete one.
func TestNetworkFlowTruncationIsDeclared(t *testing.T) {
	line := `{"agent_id":"a","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:00Z",
		"src_ip":"10.0.0.1","dst_ip":"10.0.0.2","flow_proto":"udp","flow_truncated":true}`
	var ev Event
	if err := DecodeStrict([]byte(line), &ev); err != nil {
		t.Fatalf("truncated flow rejected: %v", err)
	}
	if !ev.FlowTruncated {
		t.Fatal("flow_truncated did not survive decoding")
	}
}

// TestNetworkFlowRoundTrip proves the fields a consumer reads survive JSON.
func TestNetworkFlowRoundTrip(t *testing.T) {
	ev := Event{
		AgentID: "a1", EventType: "NETWORK_FLOW",
		FlowID: "f1", SrcIP: "10.0.0.5", SrcPort: 51244,
		DstIP: "203.0.113.10", DstPort: 443, FlowProto: "tcp",
		Direction: "outbound", FlowState: "closed",
		FlowBytes: 4096, FlowPackets: 12, DNSQname: "example.com",
		FlowSensor: "conntrack",
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var back Event
	if err := DecodeStrict(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.FlowBytes != 4096 || back.DstPort != 443 || back.DNSQname != "example.com" {
		t.Fatalf("round trip lost fields: %+v", back)
	}
}
