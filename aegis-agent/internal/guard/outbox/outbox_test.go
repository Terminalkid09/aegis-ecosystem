package outbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/spool"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

type fakeSender struct {
	mu            sync.Mutex
	batches       [][][]byte
	ones          [][]byte
	err           error
	failNext      int
	failFromBatch int // >0: ritarda l'errore fino al batch numero N
}

func (f *fakeSender) SendBatch(ctx context.Context, events [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failFromBatch > 0 {
		f.failFromBatch--
		if f.failFromBatch == 0 {
			return f.err
		}
	}
	if f.failNext > 0 {
		f.failNext--
		return f.err
	}
	copied := make([][]byte, len(events))
	for i := range events {
		copied[i] = append([]byte(nil), events[i]...)
	}
	f.batches = append(f.batches, copied)
	return nil
}

func (f *fakeSender) SendOne(ctx context.Context, event []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext > 0 {
		f.failNext--
		return f.err
	}
	f.ones = append(f.ones, append([]byte(nil), event...))
	return nil
}

func TestFlushBatchAndPermanentDrop(t *testing.T) {
	sender := &fakeSender{}
	o := New(sender, nil, nil)
	if err := o.Add(map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	if err := o.Add(map[string]int{"a": 2}); err != nil {
		t.Fatal(err)
	}
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sender.batches) != 1 || len(sender.batches[0]) != 2 {
		t.Fatalf("batches = %+v", sender.batches)
	}

	sender.err = &transport.HTTPError{StatusCode: http.StatusUnprocessableEntity, Body: "poison"}
	sender.failNext = 1
	o2 := New(sender, nil, nil)
	_ = o2.Add(map[string]int{"poison": 1})
	if err := o2.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o2.Stats().Dropped != 1 {
		t.Fatalf("dropped = %d", o2.Stats().Dropped)
	}
}

func TestTransientFailureSpoolsAndReplays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	sp, err := spool.New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	sender := &fakeSender{err: &transport.HTTPError{StatusCode: http.StatusInternalServerError}, failNext: 1}
	o := New(sender, sp, nil)
	_ = o.Add(map[string]string{"event": "one"})
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o.Stats().Spooled != 1 {
		t.Fatalf("spooled = %d", o.Stats().Spooled)
	}
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o.Stats().Replayed != 1 || o.Stats().Sent != 1 || len(sender.batches) != 1 {
		t.Fatalf("stats=%+v batches=%d", o.Stats(), len(sender.batches))
	}
}

func TestSpoolReplayDrainsLargerThanOneBatch(t *testing.T) {
	// Regressione: lo spool veniva svuotato solo quando entrava tutto in un
	// batch di replay. Con più record, ogni flush rimandava la STESSA testa per
	// sempre (misurato live: 670 eventi duplicati al secondo su un host).
	path := filepath.Join(t.TempDir(), "events.spool")
	sp, err := spool.New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	const total = 250
	for i := 0; i < total; i++ {
		if err := sp.Append([]byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	sender := &fakeSender{}
	o := New(sender, sp, nil)
	o.replayLimit = 100
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	delivered := 0
	for _, batch := range sender.batches {
		delivered += len(batch)
	}
	if delivered != total {
		t.Fatalf("delivered = %d, want %d", delivered, total)
	}
	remaining, err := sp.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Fatalf("spool still holds %d records", len(remaining))
	}
	before := len(sender.batches)
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sender.batches) != before {
		t.Fatalf("second flush resent %d batches", len(sender.batches)-before)
	}
}

func TestSpoolReplayKeepsUndeliveredRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	sp, err := spool.New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 250; i++ {
		if err := sp.Append([]byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	sender := &fakeSender{err: &transport.HTTPError{StatusCode: http.StatusInternalServerError}, failFromBatch: 2}
	o := New(sender, sp, nil)
	o.replayLimit = 100
	if err := o.Flush(context.Background()); err == nil {
		t.Fatal("atteso l'errore del secondo batch")
	}
	remaining, err := sp.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 150 {
		t.Fatalf("remaining = %d, want 150 (solo i primi 100 consegnati)", len(remaining))
	}
	sender.err = nil
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	remaining, err = sp.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Fatalf("spool still holds %d records after resume", len(remaining))
	}
}

func TestBatchUnsupportedFallsBackToSingles(t *testing.T) {
	sender := &fakeSender{err: &transport.HTTPError{StatusCode: http.StatusNotFound}, failNext: 1}
	o := New(sender, nil, nil)
	_ = o.Add(map[string]string{"event": "one"})
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sender.ones) != 1 || o.Stats().Sent != 1 {
		t.Fatalf("ones=%d stats=%+v", len(sender.ones), o.Stats())
	}
}

func TestBufferBoundCountsLoss(t *testing.T) {
	o := New(&fakeSender{}, nil, nil)
	o.bufferSize = 2
	for i := 0; i < 4; i++ {
		_ = o.Add(map[string]int{"n": i})
	}
	if o.Stats().Dropped != 2 || len(o.buffer) != 2 {
		t.Fatalf("dropped=%d buffer=%d", o.Stats().Dropped, len(o.buffer))
	}
}

func TestBufferOverflowSpillsToSpoolInsteadOfDropping(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	sp, err := spool.New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	sender := &scriptedSender{}
	o := New(sender, sp, nil)
	o.bufferSize = 2
	for i := 0; i < 4; i++ {
		if err := o.Add(map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	if o.Stats().Dropped != 0 || o.Stats().Spooled != 2 {
		t.Fatalf("stats after overflow = %+v, want dropped=0 spooled=2", o.Stats())
	}
	spooled, err := sp.ReadAll()
	if err != nil || len(spooled) != 2 {
		t.Fatalf("spooled = %q err=%v", spooled, err)
	}
	if len(o.buffer) != 2 {
		t.Fatalf("buffer = %d, want 2 newest events", len(o.buffer))
	}
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	counts := sender.delivered()
	for i := 0; i < 4; i++ {
		payload := fmt.Sprintf(`{"n":%d}`, i)
		if counts[payload] != 1 {
			t.Fatalf("delivered %s %d times, want once (counts=%v)", payload, counts[payload], counts)
		}
	}
	if o.Stats().Dropped != 0 || o.Stats().Spooled != 2 || o.Stats().Sent != 4 {
		t.Fatalf("final stats = %+v", o.Stats())
	}
}

func TestBufferOverflowDropsWhenSpoolIsFull(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	sp, err := spool.New(path, "secret", 80)
	if err != nil {
		t.Fatal(err)
	}
	o := New(&scriptedSender{}, sp, nil)
	o.bufferSize = 1
	for i := 0; i < 4; i++ {
		_ = o.Add(map[string]string{"padding": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"})
	}
	stats := o.Stats()
	if stats.Dropped == 0 || stats.Failed == 0 {
		t.Fatalf("spool-full overflow was silent: stats=%+v", stats)
	}
	if len(o.buffer) != 1 {
		t.Fatalf("buffer = %d, want 1", len(o.buffer))
	}
}

func TestRunFlushesOnAddAndStops(t *testing.T) {
	sender := &fakeSender{}
	o := New(sender, nil, nil)
	o.flushEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	go o.Run(ctx)
	_ = o.Add(map[string]int{"n": 1})
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if o.Stats().Sent == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if o.Stats().Sent != 1 {
		t.Fatal(fmt.Sprintf("sent=%d", o.Stats().Sent))
	}
	_ = errors.New("keep imports stable")
}

// scriptedSender makes partial fallback and repeated-error paths deterministic.
type scriptedSender struct {
	mu           sync.Mutex
	batchQueue   []error
	batchAlways  error
	singleErrs   map[string]error
	singleAlways error
	batchCalls   int
	oneCalls     int
	batches      [][][]byte
	ones         [][]byte
}

func (s *scriptedSender) SendBatch(_ context.Context, events [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchCalls++
	if s.batchAlways != nil {
		return s.batchAlways
	}
	if len(s.batchQueue) > 0 {
		err := s.batchQueue[0]
		s.batchQueue = s.batchQueue[1:]
		if err != nil {
			return err
		}
	}
	copied := make([][]byte, len(events))
	for i := range events {
		copied[i] = append([]byte(nil), events[i]...)
	}
	s.batches = append(s.batches, copied)
	return nil
}

func (s *scriptedSender) SendOne(_ context.Context, event []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.oneCalls++
	if s.singleAlways != nil {
		return s.singleAlways
	}
	if err, ok := s.singleErrs[string(event)]; ok {
		return err
	}
	s.ones = append(s.ones, append([]byte(nil), event...))
	return nil
}

func (s *scriptedSender) calls() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.batchCalls, s.oneCalls
}

func (s *scriptedSender) delivered() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int)
	for _, batch := range s.batches {
		for _, event := range batch {
			out[string(event)]++
		}
	}
	for _, event := range s.ones {
		out[string(event)]++
	}
	return out
}

func TestBatchFallbackPartialFailureDoesNotResendDelivered(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	sp, err := spool.New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	one, two, three := `{"event":"one"}`, `{"event":"two"}`, `{"event":"three"}`
	sender := &scriptedSender{
		batchQueue: []error{&transport.HTTPError{StatusCode: http.StatusNotFound}},
		singleErrs: map[string]error{two: &transport.HTTPError{StatusCode: http.StatusInternalServerError}},
	}
	o := New(sender, sp, nil)
	for _, payload := range []map[string]string{{"event": "one"}, {"event": "two"}, {"event": "three"}} {
		_ = o.Add(payload)
	}
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	remaining, err := sp.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 2 || string(remaining[0]) != two || string(remaining[1]) != three {
		t.Fatalf("remaining after partial fallback = %q, want [two three]", remaining)
	}
	sender.mu.Lock()
	sender.singleErrs = nil
	sender.mu.Unlock()
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	remaining, err = sp.ReadAll()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("spool after recovery: err=%v remaining=%q", err, remaining)
	}
	counts := sender.delivered()
	for _, payload := range []string{one, two, three} {
		if counts[payload] != 1 {
			t.Fatalf("delivered %s %d times, want exactly once (counts=%v)", payload, counts[payload], counts)
		}
	}
}

func TestSpoolReplayPartialFallbackKeepsOnlyUndelivered(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	sp, err := spool.New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	one, two, three := `{"event":"one"}`, `{"event":"two"}`, `{"event":"three"}`
	for _, payload := range []string{one, two, three} {
		if err := sp.Append([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	sender := &scriptedSender{
		batchQueue: []error{&transport.HTTPError{StatusCode: http.StatusNotFound}},
		singleErrs: map[string]error{two: &transport.HTTPError{StatusCode: http.StatusInternalServerError}},
	}
	o := New(sender, sp, nil)
	if err := o.Flush(context.Background()); err == nil {
		t.Fatal("expected the transient single failure to be returned")
	}
	remaining, err := sp.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 2 || string(remaining[0]) != two || string(remaining[1]) != three {
		t.Fatalf("remaining spool = %q, want [two three]", remaining)
	}
	sender.mu.Lock()
	sender.singleErrs = nil
	sender.mu.Unlock()
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	remaining, err = sp.ReadAll()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("spool after recovery: err=%v remaining=%q", err, remaining)
	}
	counts := sender.delivered()
	for _, payload := range []string{one, two, three} {
		if counts[payload] != 1 {
			t.Fatalf("delivered %s %d times, want exactly once (counts=%v)", payload, counts[payload], counts)
		}
	}
}

func TestSingleNotFoundIsPermanentDuringReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	sp, err := spool.New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Append([]byte(`{"event":"one"}`)); err != nil {
		t.Fatal(err)
	}
	notFound := &transport.HTTPError{StatusCode: http.StatusNotFound}
	o := New(&scriptedSender{batchAlways: notFound, singleAlways: notFound}, sp, nil)
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	remaining, err := sp.ReadAll()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("404 must drop the unsupported payload, remaining=%q err=%v", remaining, err)
	}
	if stats := o.Stats(); stats.Dropped != 1 || stats.Failed != 1 || stats.Replayed != 0 {
		t.Fatalf("stats = %+v, want dropped=1 failed=1 replayed=0", stats)
	}
}

func TestBatchTooLargeFallsBackToSingles(t *testing.T) {
	sender := &scriptedSender{batchQueue: []error{&transport.HTTPError{StatusCode: http.StatusRequestEntityTooLarge}}}
	o := New(sender, nil, nil)
	_ = o.Add(map[string]string{"event": "one"})
	_ = o.Add(map[string]string{"event": "two"})
	if err := o.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	stats := o.Stats()
	if stats.Sent != 2 || stats.Dropped != 0 {
		t.Fatalf("stats = %+v, want sent=2 dropped=0 after 413 batch fallback", stats)
	}
	if counts := sender.delivered(); counts[`{"event":"one"}`] != 1 || counts[`{"event":"two"}`] != 1 {
		t.Fatalf("delivered = %v", counts)
	}
}

func TestRunPersistsBufferedEventsOnCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	sp, err := spool.New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Append([]byte(`{"event":"seed"}`)); err != nil {
		t.Fatal(err)
	}
	sender := &scriptedSender{batchAlways: &transport.HTTPError{StatusCode: http.StatusInternalServerError}}
	o := New(sender, sp, nil)
	o.flushEvery = time.Hour
	_ = o.Add(map[string]string{"event": "buffered"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		o.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if batchCalls, _ := sender.calls(); batchCalls >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if batchCalls, _ := sender.calls(); batchCalls < 2 {
		cancel()
		t.Fatal("outbox run loop did not process the wake-up flush")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("outbox Run did not stop")
	}
	records, err := sp.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, record := range records {
		if string(record) == `{"event":"buffered"}` {
			found = true
		}
	}
	if !found {
		t.Fatalf("buffered event was lost on shutdown: spool=%q", records)
	}
}
