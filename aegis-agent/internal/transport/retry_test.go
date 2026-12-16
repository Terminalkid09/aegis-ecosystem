package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRateLimitDelayHonoursRetryAfterSeconds(t *testing.T) {
	h := http.Header{}
	h.Set("Retry-After", "2")
	d, ok := rateLimitDelay(h, time.Unix(0, 0))
	if !ok || d != 2*time.Second {
		t.Fatalf("rateLimitDelay = %s, %v; want 2s, true", d, ok)
	}
}

func TestRateLimitDelayHonoursRetryAfterHTTPDate(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	h := http.Header{}
	h.Set("Retry-After", now.Add(90*time.Second).Format(http.TimeFormat))
	d, ok := rateLimitDelay(h, now)
	if !ok || d != 90*time.Second {
		t.Fatalf("rateLimitDelay = %s, %v; want 90s, true", d, ok)
	}
}

func TestRateLimitDelayHonoursXRateLimitResetEpoch(t *testing.T) {
	now := time.Unix(1_000, 0)
	h := http.Header{}
	h.Set("X-RateLimit-Reset", "1005")
	d, ok := rateLimitDelay(h, now)
	if !ok || d != 5*time.Second {
		t.Fatalf("rateLimitDelay = %s, %v; want 5s, true", d, ok)
	}
}

func TestRateLimitDelayPastInstantMeansRetryNow(t *testing.T) {
	now := time.Unix(2_000, 0)
	h := http.Header{}
	h.Set("X-RateLimit-Reset", "1005")
	d, ok := rateLimitDelay(h, now)
	if !ok || d != 0 {
		t.Fatalf("rateLimitDelay = %s, %v; want 0, true (riprova subito)", d, ok)
	}
}

func TestRateLimitDelayWithoutHeadersIsAbsent(t *testing.T) {
	if d, ok := rateLimitDelay(http.Header{}, time.Unix(0, 0)); ok || d != 0 {
		t.Fatalf("rateLimitDelay = %s, %v; want 0, false", d, ok)
	}
}

func TestRateLimitDelayIgnoresUnparseableHeader(t *testing.T) {
	h := http.Header{}
	h.Set("Retry-After", "soon")
	if _, ok := rateLimitDelay(h, time.Unix(0, 0)); ok {
		t.Fatal("un header illeggibile non deve contare come indicazione del server")
	}
}

func TestRetryDelayForFallsBackToExponentialWithoutHeaders(t *testing.T) {
	c := &Client{RetryBaseDelay: time.Second, MaxRetryDelay: time.Minute}
	for attempt, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second} {
		if got := c.retryDelayFor(attempt, http.Header{}, time.Unix(0, 0)); got != want {
			t.Fatalf("attempt %d: %s, want %s", attempt, got, want)
		}
	}
}

func TestRetryDelayForCapsAtMaxRetryDelay(t *testing.T) {
	c := &Client{RetryBaseDelay: time.Second, MaxRetryDelay: 60 * time.Second}
	h := http.Header{}
	h.Set("Retry-After", "600")
	if got := c.retryDelayFor(1, h, time.Unix(0, 0)); got != 60*time.Second {
		t.Fatalf("got %s, want the 60s ceiling", got)
	}
}

func TestDoJSONRetriesOn429AndSucceeds(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":"rate exceeded"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), MaxAttempts: 3, RetryBaseDelay: time.Millisecond,
		MaxRetryDelay: time.Second}
	out := map[string]string{}
	if err := c.DoJSON(context.Background(), http.MethodPost, srv.URL, map[string]string{"a": "b"}, &out); err != nil {
		t.Fatalf("DoJSON: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("chiamate = %d, want 2 (429 poi 200)", got)
	}
	if out["status"] != "ok" {
		t.Fatalf("risposta = %+v", out)
	}
}

func TestDoJSONFailsFastOn401(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"detail":"invalid token"}`))
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), MaxAttempts: 5, RetryBaseDelay: time.Millisecond,
		MaxRetryDelay: time.Second}
	err := c.DoJSON(context.Background(), http.MethodPost, srv.URL, map[string]string{}, nil)
	if err == nil {
		t.Fatal("401 deve fallire")
	}
	if httpErr, ok := err.(*HTTPError); !ok || httpErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("errore = %v, want *HTTPError 401", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("chiamate = %d, want 1: un 401 non e' ritentabile", got)
	}
}

func TestDoJSONStopsAtMaxAttempts(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), MaxAttempts: 3, RetryBaseDelay: time.Millisecond,
		MaxRetryDelay: time.Second}
	if err := c.DoJSON(context.Background(), http.MethodPost, srv.URL, nil, nil); err == nil {
		t.Fatal("un 429 persistente deve restituire errore")
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("chiamate = %d, want 3 (MaxAttempts)", got)
	}
}

func TestRetryDelayClampLogsOnce(t *testing.T) {
	var buf bytes.Buffer
	c := &Client{
		RetryBaseDelay: time.Second, MaxRetryDelay: time.Minute,
		Log: slog.New(slog.NewTextHandler(&buf, nil)),
	}
	h := http.Header{}
	h.Set("Retry-After", "600") // server clock far ahead / absurd advice
	for i := 0; i < 3; i++ {
		if got := c.retryDelayFor(1, h, time.Unix(0, 0)); got != time.Minute {
			t.Fatalf("delay = %s, want ceiling 1m", got)
		}
	}
	if n := strings.Count(buf.String(), "clamped to ceiling"); n != 1 {
		t.Fatalf("clamp diagnostic logged %d times, want exactly once:\n%s", n, buf.String())
	}
	// Skew +30 s beyond an advised wait stays clamped and finite.
	h2 := http.Header{}
	h2.Set("Retry-After", time.Date(2026, 12, 13, 12, 0, 30, 0, time.UTC).Format(http.TimeFormat))
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	if got := c.retryDelayFor(1, h2, now); got != 30*time.Second {
		t.Fatalf("skewed Retry-After delay = %s, want 30s (advised, under ceiling)", got)
	}
}
