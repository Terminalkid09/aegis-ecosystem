// Package outbox batches endpoint events and falls back to the encrypted
// spool on transient failures. It deliberately does not know HTTP endpoints:
// the caller supplies a Sender, which keeps retry/format tests local.
//
// Delivery semantics are at-least-once, not exactly-once. A batch is removed
// from the spool only after the sender accepted it; if the spool rewrite fails
// after that acceptance (or the process crashes before it), the records stay
// in the spool and a later flush may send them again. A lost response after a
// server-side accept has the same duplicate window. Payloads carry event_id
// where available so consumers can deduplicate, but duplicates are possible
// by design.
package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/spool"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

const (
	DefaultBatchSize     = 25
	DefaultBufferSize    = 2000
	DefaultFlushEvery    = 500 * time.Millisecond
	DefaultReplayLimit   = 100
	shutdownFlushTimeout = 2 * time.Second
	maxOverflowSpillSize = 64
)

type Sender interface {
	SendBatch(ctx context.Context, events [][]byte) error
	SendOne(ctx context.Context, event []byte) error
}

// spoolStore is the bounded encrypted queue used by the outbox. Tests inject a
// fake to observe batch/rewrite calls and lock behavior without real fsyncs.
type spoolStore interface {
	AppendBatch(payloads [][]byte) (int, error)
	ReadBatch(start int64, limit int) ([][]byte, int64, error)
	RemovePrefix(count int) error
	Quarantine() error
}

type Stats struct {
	Received  uint64
	Sent      uint64
	Dropped   uint64
	Spooled   uint64
	Replayed  uint64
	Corrupted uint64
	Failed    uint64
}

type Outbox struct {
	sender Sender
	spool  spoolStore
	log    *slog.Logger

	batchSize   int
	bufferSize  int
	flushEvery  time.Duration
	replayLimit int

	mu      sync.Mutex
	spillMu sync.Mutex
	buffer  [][]byte
	wake    chan struct{}
	done    chan struct{}

	running atomic.Bool
	stop    context.CancelFunc

	received  atomic.Uint64
	sent      atomic.Uint64
	dropped   atomic.Uint64
	spooled   atomic.Uint64
	replayed  atomic.Uint64
	corrupted atomic.Uint64
	failed    atomic.Uint64
}

func New(sender Sender, sp *spool.Spool, logger *slog.Logger) *Outbox {
	if logger == nil {
		logger = slog.Default()
	}
	var store spoolStore
	if sp != nil {
		store = sp
	}
	return &Outbox{
		sender:      sender,
		spool:       store,
		log:         logger,
		batchSize:   DefaultBatchSize,
		bufferSize:  DefaultBufferSize,
		flushEvery:  DefaultFlushEvery,
		replayLimit: DefaultReplayLimit,
		wake:        make(chan struct{}, 1),
		done:        make(chan struct{}),
	}
}

func overflowSpillBatch(bufferSize int) int {
	if bufferSize <= 0 {
		return 0
	}
	n := bufferSize / 32
	if n < 1 {
		n = 1
	}
	if n > maxOverflowSpillSize {
		n = maxOverflowSpillSize
	}
	return n
}

func (o *Outbox) Stats() Stats {
	return Stats{
		Received:  o.received.Load(),
		Sent:      o.sent.Load(),
		Dropped:   o.dropped.Load(),
		Spooled:   o.spooled.Load(),
		Replayed:  o.replayed.Load(),
		Corrupted: o.corrupted.Load(),
		Failed:    o.failed.Load(),
	}
}

func (o *Outbox) Add(value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("outbox marshal: %w", err)
	}
	o.received.Add(1)
	for {
		o.mu.Lock()
		if o.bufferSize <= 0 || len(o.buffer) < o.bufferSize {
			o.buffer = append(o.buffer, payload)
			o.mu.Unlock()
			break
		}
		o.mu.Unlock()

		// Buffer full: spill a bounded chunk of the oldest events in one
		// AppendBatch/fsync. o.mu is released before the fsync so concurrent
		// producers can use the space that the chunk freed.
		o.spillMu.Lock()
		o.mu.Lock()
		if o.bufferSize <= 0 || len(o.buffer) < o.bufferSize {
			o.mu.Unlock()
			o.spillMu.Unlock()
			continue
		}
		n := overflowSpillBatch(o.bufferSize)
		if n > len(o.buffer) {
			n = len(o.buffer)
		}
		spill := make([][]byte, n)
		copy(spill, o.buffer[:n])
		for i := 0; i < n; i++ {
			o.buffer[i] = nil
		}
		o.buffer = o.buffer[n:]
		o.buffer = append(o.buffer, payload)
		o.mu.Unlock()
		o.spillBatchLocked(spill, true)
		o.spillMu.Unlock()
		break
	}
	select {
	case o.wake <- struct{}{}:
	default:
	}
	return nil
}

// Run starts the flush loop and blocks until ctx is cancelled. It is safe to
// call once; Add may continue while it runs.
func (o *Outbox) Run(ctx context.Context) {
	if !o.running.CompareAndSwap(false, true) {
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	o.stop = cancel
	defer close(o.done)
	defer o.running.Store(false)
	ticker := time.NewTicker(o.flushEvery)
	defer ticker.Stop()

	_ = o.Flush(runCtx)
	for {
		select {
		case <-runCtx.Done():
			o.drainBuffer()
			return
		case <-ticker.C:
			_ = o.Flush(runCtx)
		case <-o.wake:
			_ = o.Flush(runCtx)
		}
	}
}

// drainBuffer runs when the delivery loop stops. With a spool it appends the
// buffered payloads so the next start replays them; without a spool it makes
// one bounded best-effort attempt instead of silently discarding the buffer.
func (o *Outbox) drainBuffer() {
	for {
		o.mu.Lock()
		if len(o.buffer) == 0 {
			o.mu.Unlock()
			return
		}
		batch := o.buffer
		o.buffer = nil
		o.mu.Unlock()

		if o.spool != nil {
			o.spoolOrDrop(batch)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), shutdownFlushTimeout)
		_ = o.deliver(ctx, batch)
		cancel()
	}
}

func (o *Outbox) Stop() {
	if o.stop != nil {
		o.stop()
	}
}

// Flush sends spooled records first, then buffered records. A successful
// batch clears only what was sent. Transient failures are spooled; permanent
// 4xx payloads are dropped and counted, so one poison event never blocks the
// queue forever.
func (o *Outbox) Flush(ctx context.Context) error {
	if err := o.replaySpool(ctx); err != nil {
		return err
	}
	for {
		o.mu.Lock()
		if len(o.buffer) == 0 {
			o.mu.Unlock()
			return nil
		}
		n := o.batchSize
		if n > len(o.buffer) {
			n = len(o.buffer)
		}
		batch := make([][]byte, n)
		copy(batch, o.buffer[:n])
		for i := 0; i < n; i++ {
			o.buffer[i] = nil
		}
		o.buffer = o.buffer[n:]
		o.mu.Unlock()

		if err := o.deliver(ctx, batch); err != nil {
			return err
		}
	}
}

func (o *Outbox) replaySpool(ctx context.Context) error {
	if o.spool == nil {
		return nil
	}
	limit := o.replayLimit
	if limit <= 0 {
		limit = DefaultReplayLimit
	}
	// Replay in bounded batches, but remove the consumed prefix once at the
	// end of the pass. Removing after every batch rewrote and fsynced the
	// whole remaining spool per batch (O(n^2) I/O with a large backlog).
	// Delivery is at-least-once: if this single rewrite fails after a batch
	// was accepted, the records stay in the spool and may be sent again.
	var offset int64
	consumedTotal := 0
	terminalRemaining := 0
	var terminalErr error
	var readErr error
	for {
		records, nextOffset, err := o.spool.ReadBatch(offset, limit)
		if err != nil {
			readErr = err
			break
		}
		if len(records) == 0 {
			break
		}
		delivered, remaining, err := o.deliverBatch(ctx, records)
		o.replayed.Add(uint64(delivered))
		consumed := len(records) - len(remaining)
		if consumed > 0 {
			consumedTotal += consumed
			if len(remaining) == 0 {
				offset = nextOffset
			}
		}
		if len(remaining) > 0 {
			terminalRemaining = len(remaining)
			terminalErr = err
			break
		}
		if len(records) < limit {
			break
		}
	}
	if consumedTotal > 0 {
		if rmErr := o.spool.RemovePrefix(consumedTotal); rmErr != nil {
			o.failed.Add(1)
			if errors.Is(rmErr, spool.ErrCorrupt) {
				o.corrupted.Add(1)
				if qerr := o.spool.Quarantine(); qerr != nil {
					o.failed.Add(1)
				}
				if terminalRemaining > 0 {
					o.failed.Add(uint64(terminalRemaining))
					if terminalErr != nil {
						return terminalErr
					}
				}
				return nil
			}
			if terminalRemaining > 0 {
				o.failed.Add(uint64(terminalRemaining))
				if terminalErr != nil {
					return terminalErr
				}
			}
			if readErr == nil {
				return rmErr
			}
		}
	}
	if readErr != nil {
		if errors.Is(readErr, spool.ErrCorrupt) {
			o.corrupted.Add(1)
			if qerr := o.spool.Quarantine(); qerr != nil {
				o.failed.Add(1)
			}
		} else {
			o.failed.Add(1)
		}
		return nil
	}
	if terminalRemaining > 0 {
		o.failed.Add(uint64(terminalRemaining))
		return terminalErr
	}
	return nil
}

// deliverBatch sends one batch and reports how many payloads were delivered and
// which suffix, if any, must be retained (a transient failure). Permanent
// failures are dropped and counted here; events already delivered before a
// later single failure are never returned in remaining.
func (o *Outbox) deliverBatch(ctx context.Context, batch [][]byte) (int, [][]byte, error) {
	if len(batch) == 0 {
		return 0, nil, nil
	}
	delivered := 0
	err := o.sender.SendBatch(ctx, batch)
	if err == nil {
		o.sent.Add(uint64(len(batch)))
		return len(batch), nil, nil
	}
	if batchUnsupported(err) {
		for i, event := range batch {
			singleErr := o.sender.SendOne(ctx, event)
			if singleErr == nil {
				o.sent.Add(1)
				delivered++
				continue
			}
			if permanent(singleErr) {
				o.dropped.Add(1)
				o.failed.Add(1)
				continue
			}
			return delivered, batch[i:], singleErr
		}
		return delivered, nil, nil
	}
	if permanent(err) {
		o.dropped.Add(uint64(len(batch)))
		o.failed.Add(uint64(len(batch)))
		return 0, nil, nil
	}
	return 0, batch, err
}

func (o *Outbox) deliver(ctx context.Context, batch [][]byte) error {
	_, remaining, _ := o.deliverBatch(ctx, batch)
	if len(remaining) == 0 {
		return nil
	}
	o.failed.Add(uint64(len(remaining)))
	// The delivery failure is already counted above; a failed spool write
	// after this point must not count the same events as failed twice.
	o.spillMu.Lock()
	o.spillBatchLocked(remaining, false)
	o.spillMu.Unlock()
	return nil
}

// spillBatchLocked writes a spill batch under one fsync. Callers that need to
// serialize spill batches against each other hold o.spillMu; o.mu is never held
// during the fsync. countFailure is false when the caller already counted the
// batch as a delivery failure.
func (o *Outbox) spillBatchLocked(batch [][]byte, countFailure bool) {
	if len(batch) == 0 {
		return
	}
	if o.spool == nil {
		o.dropped.Add(uint64(len(batch)))
		return
	}
	n, err := o.spool.AppendBatch(batch)
	if n > 0 {
		o.spooled.Add(uint64(n))
	}
	if n < len(batch) {
		remaining := uint64(len(batch) - n)
		o.dropped.Add(remaining)
		if err != nil && countFailure {
			o.failed.Add(remaining)
		}
	}
}

func (o *Outbox) spillBatch(batch [][]byte) {
	o.spillMu.Lock()
	defer o.spillMu.Unlock()
	o.spillBatchLocked(batch, true)
}

func (o *Outbox) spoolOrDrop(batch [][]byte) {
	o.spillBatch(batch)
}

func statusOf(err error) int {
	var httpErr *transport.HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.StatusCode
	}
	return 0
}

func batchUnsupported(err error) bool {
	switch statusOf(err) {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge, http.StatusNotImplemented:
		return true
	default:
		return false
	}
}

func permanent(err error) bool {
	switch statusOf(err) {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed,
		http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType,
		http.StatusUnprocessableEntity, http.StatusNotImplemented:
		return true
	default:
		return false
	}
}
