//go:build windows

package flow

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func isLoopbackPair(ev ETWNetworkData) bool {
	s := net.ParseIP(strings.TrimSpace(ev.SrcAddr))
	d := net.ParseIP(strings.TrimSpace(ev.DstAddr))
	return s != nil && d != nil && s.IsLoopback() && d.IsLoopback()
}

// TestETWLiveHelperFileMapping is opt-in: set AEGIS_ETW_LIVE_FILE to a JSONL
// capture produced by an elevated aegis-etw.exe run with loopback IPv4/IPv6
// TCP/UDP traffic. It feeds the raw lines through the same ETWLineConsumer
// the agent uses and requires the eight Kernel-Network data IDs mapped.
func TestETWLiveHelperFileMapping(t *testing.T) {
	path := strings.TrimSpace(os.Getenv("AEGIS_ETW_LIVE_FILE"))
	if path == "" {
		t.Skip("AEGIS_ETW_LIVE_FILE not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read live ETW capture: %v", err)
	}
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	tb := NewTable(256, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"127.0.0.1", "::1"})
	consumer := NewETWLineConsumer(tb)

	loopbackIDs := make(map[int]int)
	loopbackByFamily := map[string]int{}
	mappedExpected := 0
	lines := 0
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		lines++
		var ev ETWNetworkData
		isNetData := json.Unmarshal([]byte(line), &ev) == nil && ev.EventType == ETWEventNetworkData
		if rec, ok := ParseETWNetworkDataLine(line); ok && isNetData {
			mappedExpected++
			if isLoopbackPair(ev) {
				loopbackIDs[ev.ETWID]++
				if rec.Direction != DirUnknown {
					t.Errorf("loopback ETW record direction = %q, want unknown: id=%d", rec.Direction, ev.ETWID)
				}
				if strings.Contains(rec.SrcIP, ":") {
					loopbackByFamily["v6"]++
				} else {
					loopbackByFamily["v4"]++
				}
				if rec.OwnerPID <= 0 || rec.Sensor != SensorETW {
					t.Errorf("mapped loopback ETW record missing pid/sensor: %+v", rec)
				}
			}
		} else if isNetData && isLoopbackPair(ev) {
			t.Errorf("loopback NETWORK_DATA line rejected by mapper: id=%d line=%s", ev.ETWID, line)
		}
		consumer.Line(line, t0)
	}
	st := consumer.Stats()
	if st.Lines != int64(lines) {
		t.Fatalf("consumer lines = %d, file non-empty lines = %d", st.Lines, lines)
	}
	if st.Mapped != int64(mappedExpected) {
		t.Fatalf("consumer mapped = %d, mapper mapped = %d", st.Mapped, mappedExpected)
	}
	required := []int{etwTCPv4Send, etwTCPv4Recv, etwTCPv6Send, etwTCPv6Recv, etwUDPv4Send, etwUDPv4Recv, etwUDPv6Send, etwUDPv6Recv}
	var missing []int
	for _, id := range required {
		if loopbackIDs[id] == 0 {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("live capture missing loopback Kernel-Network data IDs %v; observed loopback counts %v", missing, loopbackIDs)
	}
	if loopbackByFamily["v4"] == 0 || loopbackByFamily["v6"] == 0 {
		t.Fatalf("live capture lacks loopback family coverage: %v", loopbackByFamily)
	}
	activeBefore := tb.Stats().Active
	if activeBefore == 0 {
		t.Fatalf("live capture produced no live flow entries")
	}
	if len(emitted) != 0 {
		t.Fatalf("ETW produced %d close emissions before idle timeout", len(emitted))
	}
	tb.Tick(t0.Add(TCPIdleTimeout + time.Second))
	if len(emitted) == 0 {
		t.Fatalf("ETW live flows did not expire after idle timeout")
	}
	for _, rec := range emitted {
		if rec.State != StateExpired || rec.Sensor != SensorETW || rec.Bytes != 0 || rec.Packets != 0 {
			t.Fatalf("ETW expiry invented state/counters: %+v", rec)
		}
		ev := rec.ToEvent("agent-live", "winhost", "windows", "5.0.0", t0)
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		text := string(raw)
		if strings.Contains(text, `"flow_bytes"`) || strings.Contains(text, `"flow_packets"`) || strings.Contains(text, `"owner_process"`) {
			t.Fatalf("ETW event carries unobserved fields: %s", text)
		}
	}
	t.Logf("ETW_LIVE lines=%d mapped=%d rejected=%d loopback_id_counts=%v loopback=%v active_before_tick=%d expired=%d",
		st.Lines, st.Mapped, st.Rejected, loopbackIDs, loopbackByFamily, activeBefore, len(emitted))
}
