package flow

import (
	"testing"
	"time"
)

func TestRealtimeOpenAndUpdateEmittedBeforeClose(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	table := NewTable(8, func(r Record) { emitted = append(emitted, r) })
	table.SetRealtime(RealtimeOptions{OpenAfter: 2 * time.Second, UpdateEvery: 3 * time.Second})
	base := Record{
		Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 40000, DstIP: "203.0.113.10", DstPort: 443,
		State: StateEstablished, Sensor: SensorConntrack,
	}
	table.Observe(base, t0)
	table.Tick(t0.Add(time.Second))
	if len(emitted) != 0 {
		t.Fatalf("emitted before open threshold: %+v", emitted)
	}
	table.Tick(t0.Add(2 * time.Second))
	if len(emitted) != 1 || emitted[0].State != StateEstablished {
		t.Fatalf("open snapshot = %+v, want one established event", emitted)
	}
	if st := table.Stats(); st.OpenEmitted != 1 || st.UpdateEmitted != 0 {
		t.Fatalf("stats after open = %+v", st)
	}
	table.Tick(t0.Add(4 * time.Second))
	if len(emitted) != 1 {
		t.Fatalf("update emitted before interval: %+v", emitted)
	}
	table.Tick(t0.Add(5 * time.Second))
	if len(emitted) != 2 || emitted[1].State != StateEstablished {
		t.Fatalf("update snapshot = %+v, want second established event", emitted)
	}
	if st := table.Stats(); st.OpenEmitted != 1 || st.UpdateEmitted != 1 {
		t.Fatalf("stats after update = %+v", st)
	}
	closed := base
	closed.CloseSeen = true
	table.Observe(closed, t0.Add(6*time.Second))
	if len(emitted) != 3 || emitted[2].State != StateClosed {
		t.Fatalf("close snapshot = %+v, want terminal closed event", emitted)
	}
	first := emitted[0].ToEvent("a1", "host", "linux", "dev", time.Now())
	last := emitted[2].ToEvent("a1", "host", "linux", "dev", time.Now())
	if first.FlowID != last.FlowID {
		t.Fatalf("flow id changed across snapshots: %s vs %s", first.FlowID, last.FlowID)
	}
	if !last.Timestamp.After(first.Timestamp) {
		t.Fatalf("close timestamp %v not after open %v", last.Timestamp, first.Timestamp)
	}
}

func TestRealtimeShortFlowOnlyEmitsClosed(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	table := NewTable(8, func(r Record) { emitted = append(emitted, r) })
	table.SetRealtime(RealtimeOptions{OpenAfter: 5 * time.Second, UpdateEvery: 30 * time.Second})
	base := Record{
		Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 40000, DstIP: "203.0.113.10", DstPort: 443,
		State: StateEstablished, Sensor: SensorConntrack,
	}
	table.Observe(base, t0)
	table.Tick(t0.Add(3 * time.Second))
	closed := base
	closed.CloseSeen = true
	table.Observe(closed, t0.Add(4*time.Second))
	if len(emitted) != 1 || emitted[0].State != StateClosed {
		t.Fatalf("short flow emitted = %+v", emitted)
	}
	if st := table.Stats(); st.OpenEmitted != 0 || st.UpdateEmitted != 0 {
		t.Fatalf("short flow realtime stats = %+v", st)
	}
}

func TestRealtimeByteDeltaForcesUpdateAndLegacyDefaultUnchanged(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	table := NewTable(8, func(r Record) { emitted = append(emitted, r) })
	table.SetRealtime(RealtimeOptions{OpenAfter: 2 * time.Second, UpdateEvery: 30 * time.Second})
	base := Record{
		Proto: "tcp", SrcIP: "10.0.0.1", SrcPort: 40000, DstIP: "203.0.113.10", DstPort: 443,
		State: StateEstablished, Sensor: SensorConntrack,
	}
	table.Observe(base, t0)
	table.Tick(t0.Add(2 * time.Second))
	big := base
	big.Bytes = PeriodicBytesDelta
	table.Observe(big, t0.Add(3*time.Second))
	table.Tick(t0.Add(4 * time.Second))
	if len(emitted) != 2 || emitted[1].Bytes != PeriodicBytesDelta {
		t.Fatalf("byte-delta update = %+v", emitted)
	}

	legacy := NewTable(8, func(Record) {})
	legacy.Observe(base, t0)
	legacy.Observe(base, t0.Add(10*time.Second))
	legacy.Tick(t0.Add(2 * time.Second))
	legacy.Tick(t0.Add(PeriodicInterval - time.Second))
	if st := legacy.Stats(); st.Emitted != 0 {
		t.Fatalf("legacy table emitted early: %+v", st)
	}
	legacy.Tick(t0.Add(PeriodicInterval + time.Second))
	if st := legacy.Stats(); st.Emitted != 1 || st.OpenEmitted != 0 || st.UpdateEmitted != 1 {
		t.Fatalf("legacy periodic stats = %+v", st)
	}
}
