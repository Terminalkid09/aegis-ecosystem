package etw

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
)

func TestNextBackoffIsBounded(t *testing.T) {
	if got := nextBackoff(0, 0); got != defaultBackoffMin {
		t.Fatalf("zero backoff = %s", got)
	}
	if got := nextBackoff(time.Second, 5*time.Second); got != 2*time.Second {
		t.Fatalf("double = %s", got)
	}
	if got := nextBackoff(4*time.Second, 5*time.Second); got != 5*time.Second {
		t.Fatalf("cap = %s", got)
	}
}

func TestSupervisorRestartsAfterStreamEnds(t *testing.T) {
	var mu sync.Mutex
	starts := 0
	s := &Supervisor{
		log:        slog.Default(),
		backoffMin: 5 * time.Millisecond,
		backoffMax: 20 * time.Millisecond,
		startFn: func(ctx context.Context, emit func(event.Event)) (*Stream, bool) {
			mu.Lock()
			starts++
			n := starts
			mu.Unlock()
			if n == 1 {
				stream := &Stream{done: make(chan struct{})}
				go func() {
					time.Sleep(10 * time.Millisecond)
					stream.Stop()
				}()
				return stream, true
			}
			return nil, false
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)

	// Il backoff massimo e' 20 ms: 5 s non rende il test piu' lento quando
	// funziona, ma evita che una macchina carica (CI, container in parallelo)
	// faccia scadere il watchdog solo per scheduling.
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := starts
		mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("watchdog did not restart after the stream ended")
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.Stop()
	if s.Restarts() != 1 {
		t.Fatalf("restarts = %d, want 1 (the started stream ended once)", s.Restarts())
	}
	if s.StartFailures() < 1 {
		t.Fatalf("start failures = %d, want >= 1 (second start returned false)", s.StartFailures())
	}
	if s.Running() {
		t.Fatal("supervisor still reports running after Stop")
	}
}

// A helper that never starts (filtered token, missing or untrusted binary) is
// a start failure loop, not a crash-looping collector. Restarts must stay zero
// and the failure counter must advance so the fleet can tell the two apart.
func TestSupervisorStartFailuresAreNotRestarts(t *testing.T) {
	s := &Supervisor{
		log:        slog.Default(),
		backoffMin: 2 * time.Millisecond,
		backoffMax: 4 * time.Millisecond,
		startFn: func(ctx context.Context, emit func(event.Event)) (*Stream, bool) {
			return nil, false
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for s.StartFailures() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("supervisor did not record failed start attempts")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := s.Restarts(); got != 0 {
		t.Fatalf("restarts = %d, want 0 when ETW never started", got)
	}
	if s.Running() {
		t.Fatal("supervisor reports running without a stream")
	}
	if got := s.LastReason(); got != "start-failed" {
		t.Fatalf("last reason = %q, want start-failed", got)
	}
	s.Stop()
}

// Stop is an explicit operator action, not a stream loss; it must not be
// counted as a restart or overwrite the reason with stream-ended.
func TestSupervisorStopDoesNotCountAsRestart(t *testing.T) {
	started := make(chan struct{})
	var once sync.Once
	s := &Supervisor{
		log:        slog.Default(),
		backoffMin: 2 * time.Millisecond,
		backoffMax: 4 * time.Millisecond,
		startFn: func(ctx context.Context, emit func(event.Event)) (*Stream, bool) {
			once.Do(func() { close(started) })
			return &Stream{done: make(chan struct{})}, true
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("supervisor stream did not start")
	}
	time.Sleep(20 * time.Millisecond)
	s.Stop()
	time.Sleep(30 * time.Millisecond)
	if got := s.Restarts(); got != 0 {
		t.Fatalf("restarts after explicit Stop = %d, want 0", got)
	}
	if got := s.LastReason(); got == "stream-ended" {
		t.Fatalf("explicit Stop recorded as stream-ended: %q", got)
	}
}
