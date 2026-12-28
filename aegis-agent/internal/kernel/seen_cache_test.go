package kernel

import (
	"testing"
	"time"
)

func TestSeenCacheStaysBounded(t *testing.T) {
	const maxKeys = 16
	cache := NewSeenCache(time.Hour, maxKeys)
	now := time.Now()
	for i := 0; i < 200; i++ {
		event := map[string]any{
			"event_type": "PROCESS_CREATED",
			"pid":        1000 + i,
			"ts_ns":      i + 1,
		}
		if cache.Check(event, now) {
			t.Fatalf("distinct event %d reported as duplicate", i)
		}
	}
	if len(cache.seen) > maxKeys {
		t.Fatalf("seen cache holds %d keys, want at most %d", len(cache.seen), maxKeys)
	}
	// The newest key must remain tracked so an immediate duplicate is caught.
	newest := map[string]any{"event_type": "PROCESS_CREATED", "pid": 1199, "ts_ns": 200}
	if !cache.Check(newest, now) {
		t.Fatal("duplicate of the newest event was not detected")
	}
}
