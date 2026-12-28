package budget

import (
	"sync"
	"time"
)

// Defaults are the S6 budget: a per-host ceiling on what a collector may emit.
//
// The numbers are deliberately generous. The measured steady state in
// docs/benchmarks/5.0/sensor-inventory.md is 114 events/min on Windows and
// 8/min on Linux idle, with a 402/min eBPF idle figure; a 50-process burst in
// 41.6 s is ~72 events/min. A ceiling of 6,000 events/min sits far above any
// real workload and far below a runaway loop, which is the point: it must never
// fire on a healthy host, and it must fire before the Brain is flooded.
const (
	DefaultEventsPerMinute = 6000
	DefaultBytesPerMinute  = 16 << 20 // 16 MiB/min
	window                 = time.Minute
)

// Decision is what the caller must do with one event.
type Decision struct {
	// Allow is false when the event is over budget and must not be emitted.
	Allow bool
	// Sampled is the value to put in the event's `sampling` field. Empty means
	// the event is whole; anything else says how it was reduced.
	Sampled string
	// Reason is a short, loggable explanation, empty when nothing was dropped.
	Reason string
}

// Limiter is a sliding-window budget over events and bytes.
//
// It is not a token bucket on purpose: a bucket lets a burst through and then
// starves, which for telemetry means the events around an incident are the ones
// lost. A fixed window with a declared sampling ratio degrades predictably and
// is explainable to an operator ("we kept 1 in 4 for the rest of this minute").
type Limiter struct {
	mu sync.Mutex

	maxEvents int
	maxBytes  int

	windowStart time.Time
	events      int
	bytes       int

	// dropped counts what this limiter refused in the current window, so the
	// caller can log a real number instead of "some events were dropped".
	dropped int

	now func() time.Time
}

// New builds a limiter. A non-positive value falls back to the default, so a
// misconfigured host cannot accidentally disable the ceiling.
func New(maxEvents, maxBytes int) *Limiter {
	if maxEvents <= 0 {
		maxEvents = DefaultEventsPerMinute
	}
	if maxBytes <= 0 {
		maxBytes = DefaultBytesPerMinute
	}
	return &Limiter{
		maxEvents:   maxEvents,
		maxBytes:    maxBytes,
		windowStart: time.Now(),
		now:         time.Now,
	}
}

// NewWithClock is New with an injectable clock, so the window can be tested
// without sleeping for a minute.
func NewWithClock(maxEvents, maxBytes int, now func() time.Time) *Limiter {
	l := New(maxEvents, maxBytes)
	if now != nil {
		l.now = now
		l.windowStart = now()
	}
	return l
}

// Admit decides whether one event of size bytes may be emitted.
//
// The rule is: under budget, emit whole. Over budget, emit a declared sample
// (one in SamplingEvery) rather than nothing, so a flood still leaves a trace
// and the loss is visible in the `sampling` field and in the log line the
// caller writes. Nothing is ever dropped silently.
func (l *Limiter) Admit(size int) Decision {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.rollWindowLocked()

	if size < 0 {
		size = 0
	}

	// Over budget on either axis: sample instead of dropping everything.
	if l.events+1 > l.maxEvents || l.bytes+size > l.maxBytes {
		l.dropped++
		// Keep one event in every SamplingEvery, counted from the drop count,
		// so the retained events are evenly spread across the window.
		if l.dropped%SamplingEvery != 0 {
			return Decision{
				Allow:   false,
				Sampled: "dropped",
				Reason:  "volume budget exceeded",
			}
		}
		return Decision{
			Allow:   true,
			Sampled: "sampled:1-in-" + itoa(SamplingEvery),
			Reason:  "volume budget exceeded, sampling",
		}
	}

	l.events++
	l.bytes += size
	return Decision{Allow: true}
}

// SamplingEvery is the declared ratio kept once the budget is exceeded. It is a
// constant, not a config knob, because a per-host ratio that nobody can read
// from the event is how a sampling claim becomes unfalsifiable.
const SamplingEvery = 4

func (l *Limiter) rollWindowLocked() {
	now := l.now()
	if now.Sub(l.windowStart) >= window {
		l.windowStart = now
		l.events = 0
		l.bytes = 0
		l.dropped = 0
	}
}

// Dropped reports how many events this limiter refused in the current window.
func (l *Limiter) Dropped() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollWindowLocked()
	return l.dropped
}

// Snapshot is a read-only view for the heartbeat and for tests.
type Snapshot struct {
	Events   int
	Bytes    int
	Dropped  int
	Max      int
	MaxBytes int
}

func (l *Limiter) Snapshot() Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollWindowLocked()
	return Snapshot{Events: l.events, Bytes: l.bytes, Dropped: l.dropped, Max: l.maxEvents, MaxBytes: l.maxBytes}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
