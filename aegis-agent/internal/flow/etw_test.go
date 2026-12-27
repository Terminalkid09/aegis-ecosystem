package flow

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestParseETWNetworkDataLineMapsTupleDirectionAndPID(t *testing.T) {
	cases := []struct {
		name      string
		line      string
		wantProto string
		wantDir   string
		wantSrc   string
		wantDst   string
		wantPID   int
	}{
		{
			"tcp4 send outbound",
			`{"event_type":"NETWORK_DATA","etw_id":10,"pid":4321,"saddr":"192.168.1.10","sport":50000,"daddr":"93.184.216.34","dport":443,"size":1460,"seqnum":7,"connid":9}`,
			"tcp", DirOutbound, "192.168.1.10", "93.184.216.34", 4321,
		},
		{
			"tcp4 recv inbound live local->remote order",
			`{"event_type":"NETWORK_DATA","etw_id":11,"pid":4321,"saddr":"192.168.1.10","sport":50000,"daddr":"93.184.216.34","dport":443,"size":1400}`,
			"tcp", DirInbound, "93.184.216.34", "192.168.1.10", 4321,
		},
		{
			"tcp6 send outbound",
			`{"event_type":"NETWORK_DATA","etw_id":26,"pid":100,"saddr":"2001:db8::10","sport":51000,"daddr":"2001:db8::20","dport":443,"size":1200}`,
			"tcp", DirOutbound, "2001:db8::10", "2001:db8::20", 100,
		},
		{
			"tcp6 recv inbound live local->remote order",
			`{"event_type":"NETWORK_DATA","etw_id":27,"pid":100,"saddr":"2001:db8::10","sport":51000,"daddr":"2001:db8::20","dport":443,"size":1200}`,
			"tcp", DirInbound, "2001:db8::20", "2001:db8::10", 100,
		},
		{
			"udp4 send outbound",
			`{"event_type":"NETWORK_DATA","etw_id":42,"pid":200,"saddr":"10.0.0.5","sport":5353,"daddr":"10.0.0.10","dport":53,"size":54}`,
			"udp", DirOutbound, "10.0.0.5", "10.0.0.10", 200,
		},
		{
			"udp4 recv inbound",
			`{"event_type":"NETWORK_DATA","etw_id":43,"pid":200,"saddr":"10.0.0.10","sport":53,"daddr":"10.0.0.5","dport":5353,"size":120}`,
			"udp", DirInbound, "10.0.0.10", "10.0.0.5", 200,
		},
		{
			"udp6 send outbound",
			`{"event_type":"NETWORK_DATA","etw_id":58,"pid":300,"saddr":"fd00::5","sport":53000,"daddr":"fd00::10","dport":53,"size":64}`,
			"udp", DirOutbound, "fd00::5", "fd00::10", 300,
		},
		{
			"udp6 recv inbound",
			`{"event_type":"NETWORK_DATA","etw_id":59,"pid":300,"saddr":"fd00::10","sport":53,"daddr":"fd00::5","dport":53000,"size":96}`,
			"udp", DirInbound, "fd00::10", "fd00::5", 300,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, ok := ParseETWNetworkDataLine(tc.line)
			if !ok {
				t.Fatalf("line rejected: %s", tc.line)
			}
			if !rec.Valid() {
				t.Fatalf("mapped record not valid: %+v", rec)
			}
			if rec.Proto != tc.wantProto || rec.Direction != tc.wantDir ||
				rec.SrcIP != tc.wantSrc || rec.DstIP != tc.wantDst ||
				rec.SrcPort <= 0 || rec.DstPort <= 0 {
				t.Fatalf("mapped tuple = %+v, want proto=%s dir=%s src=%s dst=%s",
					rec, tc.wantProto, tc.wantDir, tc.wantSrc, tc.wantDst)
			}
			if rec.OwnerPID != tc.wantPID || rec.Sensor != SensorETW {
				t.Fatalf("owner/sensor = pid %d sensor %q, want %d etw", rec.OwnerPID, rec.Sensor, tc.wantPID)
			}
			if rec.Bytes != 0 || rec.Packets != 0 {
				t.Fatalf("ETW mapping invented counters from size: %+v", rec)
			}
		})
	}
}

func TestParseETWNetworkDataLineTCPRecvSwapsLiveSocketOrder(t *testing.T) {
	// Live Windows Kernel-Network TCP DataReceived IDs 11/27 carry local
	// receiver as saddr/sport and remote sender as daddr/dport. Mapping must
	// swap both addresses and ports to sender->receiver order.
	tcp4, ok := ParseETWNetworkDataLine(`{"event_type":"NETWORK_DATA","etw_id":11,"pid":4321,"saddr":"192.168.1.10","sport":50000,"daddr":"93.184.216.34","dport":443,"size":1400}`)
	if !ok || tcp4.SrcIP != "93.184.216.34" || tcp4.SrcPort != 443 || tcp4.DstIP != "192.168.1.10" || tcp4.DstPort != 50000 || tcp4.Direction != DirInbound {
		t.Fatalf("tcp4 recv mapping = %+v ok=%v, want remote 93.184.216.34:443 -> local 192.168.1.10:50000 inbound", tcp4, ok)
	}
	tcp6, ok := ParseETWNetworkDataLine(`{"event_type":"NETWORK_DATA","etw_id":27,"pid":100,"saddr":"2001:db8::10","sport":51000,"daddr":"2001:db8::20","dport":443,"size":1200}`)
	if !ok || tcp6.SrcIP != "2001:db8::20" || tcp6.SrcPort != 443 || tcp6.DstIP != "2001:db8::10" || tcp6.DstPort != 51000 || tcp6.Direction != DirInbound {
		t.Fatalf("tcp6 recv mapping = %+v ok=%v, want remote 2001:db8::20:443 -> local 2001:db8::10:51000 inbound", tcp6, ok)
	}
	// UDP receive IDs 43/59 already carry remote sender -> local receiver.
	udp4, ok := ParseETWNetworkDataLine(`{"event_type":"NETWORK_DATA","etw_id":43,"pid":200,"saddr":"10.0.0.10","sport":53,"daddr":"10.0.0.5","dport":5353,"size":120}`)
	if !ok || udp4.SrcIP != "10.0.0.10" || udp4.SrcPort != 53 || udp4.DstIP != "10.0.0.5" || udp4.DstPort != 5353 || udp4.Direction != DirInbound {
		t.Fatalf("udp4 recv mapping = %+v ok=%v, want remote 10.0.0.10:53 -> local 10.0.0.5:5353 inbound", udp4, ok)
	}
}

func TestParseETWNetworkDataLineLoopbackDirectionUnknown(t *testing.T) {
	cases := []string{
		`{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"127.0.0.1","sport":50000,"daddr":"127.0.0.1","dport":8080,"size":100}`,
		`{"event_type":"NETWORK_DATA","etw_id":43,"pid":10,"saddr":"127.0.0.1","sport":8080,"daddr":"127.0.0.1","dport":50000,"size":100}`,
		`{"event_type":"NETWORK_DATA","etw_id":58,"pid":10,"saddr":"::1","sport":50000,"daddr":"::1","dport":53,"size":64}`,
		`{"event_type":"NETWORK_DATA","etw_id":27,"pid":10,"saddr":"::1","sport":8080,"daddr":"::1","dport":50000,"size":64}`,
	}
	for _, line := range cases {
		rec, ok := ParseETWNetworkDataLine(line)
		if !ok {
			t.Fatalf("loopback line rejected: %s", line)
		}
		if rec.Direction != DirUnknown {
			t.Errorf("loopback direction = %q, want unknown: %s", rec.Direction, line)
		}
	}
}

func TestParseETWNetworkDataLineRejectsIncompleteOrInvalid(t *testing.T) {
	cases := map[string]string{
		"empty":                ``,
		"malformed json":       `{"event_type":"NETWORK_DATA"`,
		"wrong event type":     `{"event_type":"CONNECTION_ESTABLISHED","pid":10,"remote":"93.184.216.34:443"}`,
		"connect attempt only": `{"event_type":"NETWORK_DATA","etw_id":12,"pid":10,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"established only":     `{"event_type":"NETWORK_DATA","etw_id":15,"pid":10,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"close only":           `{"event_type":"NETWORK_DATA","etw_id":13,"pid":10,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"unknown id":           `{"event_type":"NETWORK_DATA","etw_id":99,"pid":10,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"missing pid":          `{"event_type":"NETWORK_DATA","etw_id":10,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"zero pid":             `{"event_type":"NETWORK_DATA","etw_id":10,"pid":0,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"zero sport":           `{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"192.0.2.10","sport":0,"daddr":"203.0.113.5","dport":443}`,
		"zero dport":           `{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":0}`,
		"port overflow":        `{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":70000}`,
		"missing saddr":        `{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"missing daddr":        `{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"192.0.2.10","sport":50000,"dport":443}`,
		"bad saddr":            `{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"not-an-ip","sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"ipv4 event ipv6 addr": `{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"2001:db8::1","sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"ipv6 event ipv4 addr": `{"event_type":"NETWORK_DATA","etw_id":26,"pid":10,"saddr":"192.0.2.10","sport":50000,"daddr":"2001:db8::2","dport":443}`,
		"unspecified v4":       `{"event_type":"NETWORK_DATA","etw_id":42,"pid":10,"saddr":"0.0.0.0","sport":50000,"daddr":"203.0.113.5","dport":443}`,
		"unspecified v6":       `{"event_type":"NETWORK_DATA","etw_id":58,"pid":10,"saddr":"::","sport":50000,"daddr":"2001:db8::2","dport":443}`,
		"negative size":        `{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":443,"size":-1}`,
		"zone in address":      `{"event_type":"NETWORK_DATA","etw_id":26,"pid":10,"saddr":"fe80::1%12","sport":50000,"daddr":"fe80::2","dport":443}`,
		"oversized size":       `{"event_type":"NETWORK_DATA","etw_id":10,"pid":10,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":443,"size":4294967296}`,
		"oversized pid":        `{"event_type":"NETWORK_DATA","etw_id":10,"pid":4294967296,"saddr":"192.0.2.10","sport":50000,"daddr":"203.0.113.5","dport":443}`,
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			if rec, ok := ParseETWNetworkDataLine(line); ok {
				t.Fatalf("invalid line accepted as %+v", rec)
			}
		})
	}
}

// TestETWNetworkDataMergesWithoutCountersOrClose checks the table
// boundary for an ETW send+receive pair: both legs merge into one flow
// without emitting a close, counters stay absent on the wire, and the
// idle timeout expires it honestly.
func TestETWNetworkDataMergesWithoutCountersOrClose(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"10.0.0.5"})

	out, ok := ParseETWNetworkDataLine(`{"event_type":"NETWORK_DATA","etw_id":42,"pid":200,"saddr":"10.0.0.5","sport":5353,"daddr":"10.0.0.10","dport":53,"size":54}`)
	if !ok {
		t.Fatal("send line rejected")
	}
	back, ok := ParseETWNetworkDataLine(`{"event_type":"NETWORK_DATA","etw_id":43,"pid":200,"saddr":"10.0.0.10","sport":53,"daddr":"10.0.0.5","dport":5353,"size":120}`)
	if !ok {
		t.Fatal("receive line rejected")
	}
	tb.Observe(out, t0)
	tb.Observe(back, t0.Add(time.Second))
	if tb.Stats().Active != 1 || len(emitted) != 0 {
		t.Fatalf("send+receive should merge into one live flow: active=%d emitted=%d", tb.Stats().Active, len(emitted))
	}
	tb.Tick(t0.Add(62 * time.Second))
	if len(emitted) != 1 {
		t.Fatalf("expired flow emitted %d records, want 1", len(emitted))
	}
	rec := emitted[0]
	if rec.State != StateExpired || rec.Sensor != SensorETW || rec.Direction != DirOutbound {
		t.Fatalf("expired ETW record wrong state/sensor/direction: %+v", rec)
	}
	if rec.Bytes != 0 || rec.Packets != 0 {
		t.Fatalf("ETW record invented counters: %+v", rec)
	}
	ev := rec.ToEvent("a1", "winhost", "windows", "2.0.0", t0)
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, `"flow_bytes"`) || strings.Contains(text, `"flow_packets"`) {
		t.Fatalf("ETW event carries counters that were never observed: %s", text)
	}
	if !strings.Contains(text, `"flow_sensor":"etw"`) || !strings.Contains(text, `"pid":200`) {
		t.Fatalf("ETW event lacks sensor/pid: %s", text)
	}
	if strings.Contains(text, `"owner_process"`) {
		t.Fatalf("ETW event invented an owner process name: %s", text)
	}
}

// TestConsumeETWNetworkDataStreamSkipsMalformedAndMergesSendRecv checks
// the flow-owned consumer: one flow per tuple across many send/receive
// lines, malformed and non-tuple lines rejected and counted, and no
// close or counters emitted.
func TestConsumeETWNetworkDataStreamSkipsMalformedAndMergesSendRecv(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	stream := strings.Join([]string{
		`{"event_type":"NETWORK_DATA","etw_id":42,"pid":200,"saddr":"10.0.0.5","sport":5353,"daddr":"10.0.0.10","dport":53,"size":54}`,
		`{bad json`,
		`{"event_type":"CONNECTION_ESTABLISHED","pid":200,"remote":"10.0.0.10:53"}`,
		`{"event_type":"NETWORK_DATA","etw_id":43,"pid":200,"saddr":"10.0.0.10","sport":53,"daddr":"10.0.0.5","dport":5353,"size":120}`,
		``,
		`{"event_type":"NETWORK_DATA","etw_id":42,"pid":200,"saddr":"10.0.0.5","sport":5353,"daddr":"10.0.0.10","dport":53,"size":54}`,
		`{"event_type":"NETWORK_DATA","etw_id":43,"pid":200,"saddr":"10.0.0.10","sport":53,"daddr":"10.0.0.5","dport":5353,"size":120}`,
	}, "\n")
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"10.0.0.5"})
	stats, err := ConsumeETWNetworkDataStream(strings.NewReader(stream), tb, func() time.Time { return t0 })
	if err != nil {
		t.Fatalf("consume stream: %v", err)
	}
	if stats.Lines != 7 || stats.Mapped != 4 || stats.Rejected != 3 {
		t.Fatalf("stream stats = %+v, want lines=7 mapped=4 rejected=3", stats)
	}
	if tb.Stats().Active != 1 || len(emitted) != 0 {
		t.Fatalf("event-per-line instead of one flow: active=%d emitted=%d", tb.Stats().Active, len(emitted))
	}
	tb.Tick(t0.Add(61 * time.Second))
	if len(emitted) != 1 {
		t.Fatalf("idle expiry emitted %d records, want 1", len(emitted))
	}
	if emitted[0].State != StateExpired || emitted[0].Bytes != 0 || emitted[0].Packets != 0 {
		t.Fatalf("ETW expiry invented state or counters: %+v", emitted[0])
	}
}

// TestConsumeETWNetworkDataStreamReaderEndConditions covers a helper
// that dies mid-line or whose pipe fails (process terminated), and a
// short TCP socket that never sees a close event: it expires honestly
// on the TCP timeout without a fabricated close.
func TestConsumeETWNetworkDataStreamReaderEndConditions(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"10.0.0.5"})
	shortTCP := `{"event_type":"NETWORK_DATA","etw_id":10,"pid":300,"saddr":"10.0.0.5","sport":50000,"daddr":"203.0.113.5","dport":443,"size":100}` + "\n"
	broken := &failAfterReader{data: []byte(shortTCP), err: errors.New("pipe closed")}
	stats, err := ConsumeETWNetworkDataStream(broken, tb, func() time.Time { return t0 })
	if err == nil || !strings.Contains(err.Error(), "pipe closed") {
		t.Fatalf("reader error not propagated: %v", err)
	}
	if stats.Mapped != 1 || stats.Rejected != 0 {
		t.Fatalf("stats before reader error = %+v, want mapped=1 rejected=0", stats)
	}
	tb.Tick(t0.Add(61 * time.Second))
	if len(emitted) != 0 || tb.Stats().Active != 1 {
		t.Fatalf("short TCP flow expired before TCP timeout: emitted=%d active=%d", len(emitted), tb.Stats().Active)
	}
	tb.Tick(t0.Add(301 * time.Second))
	if len(emitted) != 1 || emitted[0].State != StateExpired || emitted[0].Bytes != 0 || emitted[0].Packets != 0 {
		t.Fatalf("short TCP flow did not expire honestly: %+v", emitted)
	}
	ev := emitted[0].ToEvent("a1", "winhost", "windows", "2.0.0", t0)
	raw, _ := json.Marshal(ev)
	if strings.Contains(string(raw), `"owner_process"`) || strings.Contains(string(raw), `"flow_bytes"`) {
		t.Fatalf("short TCP expiry carries unobserved fields: %s", raw)
	}
}

type failAfterReader struct {
	data []byte
	err  error
	done bool
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	if !r.done {
		r.done = true
		return 0, r.err
	}
	return 0, io.EOF
}
