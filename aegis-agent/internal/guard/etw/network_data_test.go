package etw

import (
	"strings"
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
)

func TestConsumeStreamRoutesNetworkDataAndKeepsEvents(t *testing.T) {
	src := &Source{AgentID: "agent-1", OSName: "Windows", AgentVersion: "5.0.0"}
	stream := strings.Join([]string{
		`{"event_type":"NETWORK_DATA","etw_id":10,"pid":4321,"saddr":"192.168.1.10","sport":50000,"daddr":"93.184.216.34","dport":443,"size":1460}`,
		`{"event_type":"PROCESS_CREATED","pid":4321,"comm":"curl.exe","filename":"C:\\Windows\\System32\\curl.exe"}`,
		`{"event_type":"CONNECTION_ESTABLISHED","pid":4321,"remote":"93.184.216.34:443","proto":"tcp","direction":"outbound"}`,
		`not json`,
		`{"event_type":"NETWORK_DATA",broken`,
	}, "\n")

	var networkLines []string
	var events []event.Event
	src.consumeStream(strings.NewReader(stream), func(ev event.Event) {
		events = append(events, ev)
	}, func(line string) {
		networkLines = append(networkLines, line)
	})

	if len(networkLines) != 2 || !strings.Contains(networkLines[0], `"etw_id":10`) || !strings.Contains(networkLines[1], "NETWORK_DATA") {
		t.Fatalf("network callback lines = %q, want the valid NETWORK_DATA line plus the malformed marker line", networkLines)
	}
	if len(events) != 2 {
		t.Fatalf("emitted events = %d, want PROCESS_CREATED and CONNECTION_ESTABLISHED only", len(events))
	}
	if events[0].EventType != "PROCESS_CREATED" || events[1].EventType != "CONNECTION_ESTABLISHED" {
		t.Fatalf("event types = %q, %q", events[0].EventType, events[1].EventType)
	}
}

func TestConsumeStreamWithoutNetworkHandlerDropsNetworkDataOnly(t *testing.T) {
	src := &Source{AgentID: "agent-1", OSName: "Windows", AgentVersion: "5.0.0"}
	stream := `{"event_type":"NETWORK_DATA","etw_id":11,"pid":10,"saddr":"10.0.0.2","sport":80,"daddr":"10.0.0.1","dport":50000,"size":100}` + "\n"
	var events []event.Event
	src.consumeStream(strings.NewReader(stream), func(ev event.Event) {
		events = append(events, ev)
	}, nil)
	if len(events) != 0 {
		t.Fatalf("NETWORK_DATA became a Guard event: %+v", events)
	}
}
