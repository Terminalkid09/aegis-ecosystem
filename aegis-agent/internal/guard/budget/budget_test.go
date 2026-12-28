package budget

import (
	"strings"
	"testing"
	"time"
)

// TestUnderBudgetNothingIsSampled is the baseline: a healthy host must never see
// its events marked, because a `sampling` field on a normal event is a lie that
// makes the field useless when it matters.
func TestUnderBudgetNothingIsSampled(t *testing.T) {
	l := New(100, 1<<20)
	for i := 0; i < 100; i++ {
		d := l.Admit(100)
		if !d.Allow {
			t.Fatalf("event %d refused under budget", i)
		}
		if d.Sampled != "" {
			t.Fatalf("event %d marked %q under budget, want whole", i, d.Sampled)
		}
		if d.Reason != "" {
			t.Fatalf("event %d has a reason under budget: %q", i, d.Reason)
		}
	}
	if l.Dropped() != 0 {
		t.Fatalf("dropped %d under budget, want 0", l.Dropped())
	}
}

// TestOverBudgetSamplesInsteadOfDroppingSilently is the S6 rule: when the
// budget is exceeded the behaviour is declared sampling with a metric and a log
// line, never a silent drop. Every refused event must carry a reason, and the
// dropped counter must be real.
func TestOverBudgetSamplesInsteadOfDroppingSilently(t *testing.T) {
	l := New(10, 1<<20)

	// Fill the budget.
	for i := 0; i < 10; i++ {
		if d := l.Admit(1); !d.Allow {
			t.Fatalf("event %d refused while filling the budget", i)
		}
	}

	// The next events are over budget. None may be silently dropped: each is
	// either refused with a reason, or kept as a declared sample.
	allowed, refused := 0, 0
	for i := 0; i < 40; i++ {
		d := l.Admit(1)
		if d.Allow {
			allowed++
			if !strings.HasPrefix(d.Sampled, "sampled:1-in-") {
				t.Fatalf("kept event %d with sampling=%q, want a declared ratio", i, d.Sampled)
			}
			if d.Reason == "" {
				t.Fatalf("kept event %d has no reason", i)
			}
		} else {
			refused++
			if d.Reason == "" {
				t.Fatalf("refused event %d has no reason: a silent drop", i)
			}
			if d.Sampled != "dropped" {
				t.Fatalf("refused event %d has sampling=%q, want dropped", i, d.Sampled)
			}
		}
	}

	if allowed == 0 {
		t.Fatal("nothing was kept over budget: the flood leaves no trace at all")
	}
	if refused == 0 {
		t.Fatal("nothing was refused over budget: the ceiling does nothing")
	}
	// 40 over-budget events at 1-in-4 must keep exactly 10.
	if allowed != 10 {
		t.Fatalf("kept %d of 40 over budget, want 10 (1-in-%d)", allowed, SamplingEvery)
	}
	if got := l.Dropped(); got != 40 {
		t.Fatalf("dropped counter = %d, want 40", got)
	}
}

// TestByteBudgetIsEnforcedIndependently proves the second axis works: a few
// enormous events must trip the ceiling even when the event count is low.
func TestByteBudgetIsEnforcedIndependently(t *testing.T) {
	l := New(1000, 1000)

	if d := l.Admit(900); !d.Allow || d.Sampled != "" {
		t.Fatalf("first large event: %+v", d)
	}
	// 900 + 200 > 1000: over the byte budget with only two events.
	d := l.Admit(200)
	if d.Allow && d.Sampled == "" {
		t.Fatal("byte budget not enforced: a 200-byte event passed whole at 900/1000")
	}
	if d.Reason == "" {
		t.Fatal("byte budget refusal has no reason")
	}
}

// TestWindowResets proves the ceiling is per minute, not per process lifetime:
// a host that hits the budget must recover on its own.
func TestWindowResets(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	l := NewWithClock(5, 1<<20, func() time.Time { return now })

	for i := 0; i < 5; i++ {
		if d := l.Admit(1); !d.Allow {
			t.Fatalf("event %d refused while filling", i)
		}
	}
	if d := l.Admit(1); d.Allow && d.Sampled == "" {
		t.Fatal("sixth event passed whole over a budget of 5")
	}

	// Advance past the window: the limiter must be empty again.
	now = now.Add(61 * time.Second)
	if d := l.Admit(1); !d.Allow || d.Sampled != "" {
		t.Fatalf("after the window reset: %+v, want a whole event", d)
	}
	if got := l.Dropped(); got != 0 {
		t.Fatalf("dropped counter not reset with the window: %d", got)
	}
}

// TestMisconfigurationCannotDisableTheCeiling: a zero or negative budget falls
// back to the default instead of meaning "unlimited".
func TestMisconfigurationCannotDisableTheCeiling(t *testing.T) {
	for _, tc := range []struct{ events, bytes int }{{0, 0}, {-1, -1}, {0, 1 << 20}} {
		l := New(tc.events, tc.bytes)
		s := l.Snapshot()
		if s.Max <= 0 {
			t.Fatalf("budget %+v produced Max=%d: the ceiling is off", tc, s.Max)
		}
	}
}

// TestSnapshotReportsRealNumbers keeps the heartbeat honest: the numbers it
// publishes must be the ones the limiter actually counted.
func TestSnapshotReportsRealNumbers(t *testing.T) {
	l := New(3, 1<<20)
	l.Admit(10)
	l.Admit(10)
	s := l.Snapshot()
	if s.Events != 2 || s.Bytes != 20 || s.Max != 3 || s.MaxBytes != 1<<20 {
		t.Fatalf("snapshot = %+v, want events=2 bytes=20 max=3 max_bytes=%d", s, 1<<20)
	}
}

func TestSnapshotAndDroppedExpireWithWindow(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	l := NewWithClock(2, 100, func() time.Time { return now })
	for i := 0; i < 4; i++ {
		l.Admit(10)
	}
	if s := l.Snapshot(); s.Events != 2 || s.Bytes != 20 || s.Dropped != 2 {
		t.Fatalf("before expiry snapshot = %+v, want events=2 bytes=20 dropped=2", s)
	}
	now = now.Add(61 * time.Second)
	if s := l.Snapshot(); s.Events != 0 || s.Bytes != 0 || s.Dropped != 0 || s.Max != 2 || s.MaxBytes != 100 {
		t.Fatalf("after expiry snapshot = %+v, want an empty window with ceilings preserved", s)
	}
	if got := l.Dropped(); got != 0 {
		t.Fatalf("Dropped after expiry = %d, want 0", got)
	}
}
