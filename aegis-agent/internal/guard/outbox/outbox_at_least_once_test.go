package outbox

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/spool"
)

type failingRemoveSpool struct {
	queueFakeSpool
	removeErr error
}

func (f *failingRemoveSpool) RemovePrefix(count int) error {
	if f.removeErr != nil {
		return f.removeErr
	}
	return f.queueFakeSpool.RemovePrefix(count)
}

type partialFullSpool struct {
	queueFakeSpool
}

func (f *partialFullSpool) AppendBatch(payloads [][]byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.appendBatches = append(f.appendBatches, payloads)
	if len(payloads) == 0 {
		return 0, nil
	}
	// Only the first record fits; the rest hit the cap.
	f.records = append(f.records, append([]byte(nil), payloads[0]...))
	return 1, spool.ErrFull
}

// TestReplayPrefixRemovalFailureDuplicatesOnNextPass pins the documented
// at-least-once window: delivery succeeded, but if the spool rewrite fails
// the delivered records remain queued and are sent again. The event_id stays
// the same so consumers can deduplicate.
func TestReplayPrefixRemovalFailureDuplicatesOnNextPass(t *testing.T) {
	fake := &failingRemoveSpool{removeErr: errors.New("spool rewrite failed")}
	for i := 0; i < 3; i++ {
		fake.records = append(fake.records, []byte(fmt.Sprintf(`{"event_id":"ev-%d"}`, i)))
	}
	sender := &scriptedSender{}
	o := New(sender, nil, nil)
	o.spool = fake

	if err := o.Flush(context.Background()); err == nil {
		t.Fatal("first Flush must return the prefix rewrite error")
	}
	stats := o.Stats()
	if stats.Sent != 3 || stats.Replayed != 3 || stats.Failed != 1 || stats.Dropped != 0 {
		t.Fatalf("stats after failed rewrite = %+v, want sent=3 replayed=3 failed=1 dropped=0", stats)
	}
	if len(fake.records) != 3 {
		t.Fatalf("records after failed rewrite = %d, want 3 retained", len(fake.records))
	}

	fake.removeErr = nil
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	stats = o.Stats()
	if stats.Sent != 6 || stats.Replayed != 6 || stats.Failed != 1 {
		t.Fatalf("stats after retry = %+v, want sent=6 replayed=6 failed=1", stats)
	}
	if len(fake.records) != 0 {
		t.Fatalf("records after retry = %d, want 0", len(fake.records))
	}
	counts := sender.delivered()
	for i := 0; i < 3; i++ {
		payload := fmt.Sprintf(`{"event_id":"ev-%d"}`, i)
		if counts[payload] != 2 {
			t.Fatalf("delivered %s %d times, want 2 (same event_id duplicate window): %v", payload, counts[payload], counts)
		}
	}
}

func TestSpillPartialFullCountsSpooledAndDropped(t *testing.T) {
	fake := &partialFullSpool{}
	o := New(&scriptedSender{}, nil, nil)
	o.spool = fake
	o.bufferSize = 64
	for i := 0; i < 64; i++ {
		if err := o.Add(map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	if err := o.Add(map[string]int{"n": 64}); err != nil {
		t.Fatal(err)
	}
	stats := o.Stats()
	if stats.Spooled != 1 || stats.Dropped != 1 || stats.Failed != 1 {
		t.Fatalf("stats after partial spill = %+v, want spooled=1 dropped=1 failed=1", stats)
	}
	if len(o.buffer) != 63 {
		t.Fatalf("buffer = %d, want 63 (spill chunk of 2 replaced by the newest payload)", len(o.buffer))
	}
	fake.mu.Lock()
	batches := len(fake.appendBatches)
	fake.mu.Unlock()
	if batches != 1 {
		t.Fatalf("AppendBatch calls = %d, want 1 chunked spill", batches)
	}
}
