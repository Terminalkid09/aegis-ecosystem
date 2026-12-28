package flow

import (
	"testing"
	"time"
)

func TestETWLineConsumerStatsAndMerging(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	tb := NewTable(10, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs([]string{"10.0.0.5"})
	consumer := NewETWLineConsumer(tb)

	lines := []string{
		`{"event_type":"NETWORK_DATA","etw_id":42,"pid":200,"saddr":"10.0.0.5","sport":5353,"daddr":"10.0.0.10","dport":53,"size":54}`,
		`{"event_type":"NETWORK_DATA","etw_id":43,"pid":200,"saddr":"10.0.0.10","sport":53,"daddr":"10.0.0.5","dport":5353,"size":120}`,
		`not json`,
		`{"event_type":"PROCESS_CREATED","pid":1}`,
	}
	wantOK := []bool{true, true, false, false}
	for i, line := range lines {
		if got := consumer.Line(line, t0); got != wantOK[i] {
			t.Fatalf("line %d result = %v, want %v", i, got, wantOK[i])
		}
	}
	st := consumer.Stats()
	if st.Lines != 4 || st.Mapped != 2 || st.Rejected != 2 {
		t.Fatalf("consumer stats = %+v, want lines=4 mapped=2 rejected=2", st)
	}
	if tb.Stats().Active != 1 || len(emitted) != 0 {
		t.Fatalf("consumer did not merge send/recv into one live flow: active=%d emitted=%d", tb.Stats().Active, len(emitted))
	}
	tb.Tick(t0.Add(61 * time.Second))
	if len(emitted) != 1 || emitted[0].State != StateExpired || emitted[0].Bytes != 0 || emitted[0].Packets != 0 {
		t.Fatalf("ETW expiry = %+v, want expired without counters", emitted)
	}
}

func TestETWLineConsumerNilSafe(t *testing.T) {
	var nilConsumer *ETWLineConsumer
	if nilConsumer.Line(`{"event_type":"NETWORK_DATA"}`, time.Now()) {
		t.Fatal("nil consumer accepted a line")
	}
	if got := nilConsumer.Stats(); got != (ETWStreamStats{}) {
		t.Fatalf("nil consumer stats = %+v", got)
	}
	noTable := NewETWLineConsumer(nil)
	if noTable.Line(`{"event_type":"NETWORK_DATA"}`, time.Now()) {
		t.Fatal("consumer without table accepted a line")
	}
	if got := noTable.Stats(); got.Lines != 0 {
		t.Fatalf("consumer without table counted lines: %+v", got)
	}
}
