// Package outbox batches endpoint events and falls back to the encrypted
// spool on transient failures. It deliberately does not know HTTP endpoints:
// the caller supplies a Sender, which keeps retry/format tests local.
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
)

type Sender interface {
	SendBatch(ctx context.Context, events [][]byte) error
	SendOne(ctx context.Context, event []byte) error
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
	spool  *spool.Spool
	log    *slog.Logger

	batchSize   int
	bufferSize  int
	flushEvery  time.Duration
	replayLimit int

	mu     sync.Mutex
	buffer [][]byte
	wake   chan struct{}
	done   chan struct{}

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
	return &Outbox{
		sender:      sender,
		spool:       sp,
		log:         logger,
		batchSize:   DefaultBatchSize,
		bufferSize:  DefaultBufferSize,
		flushEvery:  DefaultFlushEvery,
		replayLimit: DefaultReplayLimit,
		wake:        make(chan struct{}, 1),
		done:        make(chan struct{}),
	}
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
	o.mu.Lock()
	if o.bufferSize > 0 && len(o.buffer) >= o.bufferSize {
		// Bounded memory: spill the oldest event to the encrypted spool when
		// it still has room; drop and count it only when the spool is absent
		// or full. Losing an event while the spool is empty was a false drop.
		oldest := o.buffer[0]
		o.buffer = o.buffer[1:]
		if o.spool != nil {
			if err := o.spool.Append(oldest); err == nil {
				o.spooled.Add(1)
			} else {
				o.dropped.Add(1)
				o.failed.Add(1)
			}
		} else {
			o.dropped.Add(1)
		}
	}
	o.buffer = append(o.buffer, payload)
	o.mu.Unlock()
	o.received.Add(1)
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
	// Replay one bounded batch at a time: ReadFirst decrypts only the head
	// instead of loading the whole 50 MiB spool, and RemovePrefix drops the
	// delivered/dropped prefix by streaming the remaining encrypted bytes.
	// Records appended concurrently (for example a buffer overflow spill while
	// a batch is in flight) stay at the tail and are never overwritten.
	for {
		records, err := o.spool.ReadFirst(limit)
		if err != nil {
			if errors.Is(err, spool.ErrCorrupt) {
				o.corrupted.Add(1)
				if qerr := o.spool.Quarantine(); qerr != nil {
					o.failed.Add(1)
				}
			} else {
				o.failed.Add(1)
			}
			return nil
		}
		if len(records) == 0 {
			return nil
		}
		delivered, remaining, err := o.deliverBatch(ctx, records)
		o.replayed.Add(uint64(delivered))
		consumed := len(records) - len(remaining)
		if consumed > 0 {
			if rmErr := o.spool.RemovePrefix(consumed); rmErr != nil {
				o.failed.Add(1)
				if errors.Is(rmErr, spool.ErrCorrupt) {
					o.corrupted.Add(1)
					if qerr := o.spool.Quarantine(); qerr != nil {
						o.failed.Add(1)
					}
					if len(remaining) > 0 {
						o.failed.Add(uint64(len(remaining)))
						return err
					}
					return nil
				}
				if len(remaining) > 0 {
					o.failed.Add(uint64(len(remaining)))
					return err
				}
				return rmErr
			}
		}
		if len(remaining) > 0 {
			o.failed.Add(uint64(len(remaining)))
			return err
		}
		if len(records) < limit {
			return nil
		}
	}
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
	o.spoolOrDrop(remaining)
	return nil
}

func (o *Outbox) spoolOrDrop(batch [][]byte) {
	if o.spool == nil {
		o.dropped.Add(uint64(len(batch)))
		return
	}
	for _, event := range batch {
		if err := o.spool.Append(event); err != nil {
			o.dropped.Add(1)
			o.failed.Add(1)
			continue
		}
		o.spooled.Add(1)
	}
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
