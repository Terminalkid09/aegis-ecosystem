package flow

import "time"

// RealtimeOptions controls near-real-time NETWORK_FLOW snapshots for live
// established flows. Zero values keep the legacy cadence (only close, expiry,
// eviction and the 300 s / 1 MiB / 100k-packet periodic rule).
//
// OpenAfter > 0 emits one established snapshot for a flow that stays open at
// least that long. UpdateEvery > 0 emits established counter snapshots while
// the flow remains live, independently of the close event. All snapshots keep
// the same FlowID and end with the normal closed/expired record.
type RealtimeOptions struct {
	OpenAfter   time.Duration
	UpdateEvery time.Duration
}

// SetRealtime installs near-real-time snapshot cadence for long-lived flows.
func (t *Table) SetRealtime(opts RealtimeOptions) {
	t.mu.Lock()
	t.realtime = opts
	t.mu.Unlock()
}

// Realtime returns the active near-real-time cadence.
func (t *Table) Realtime() RealtimeOptions {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.realtime
}
