package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/identity"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

// TestRunLoopsStayIndependentAndRecoverHeartbeat verifies that a blocked or
// failing heartbeat cannot stall telemetry or command polling, and that the
// outage is visible in the heartbeat capabilities with a sanitized error until
// the next successful heartbeat clears it.
func TestRunLoopsStayIndependentAndRecoverHeartbeat(t *testing.T) {
	const secret = "spool-secret"
	var heartbeats, telemetryCalls, commandCalls atomic.Int32
	var failHeartbeat atomic.Bool
	failHeartbeat.Store(true)
	heartbeatStarted := make(chan struct{})
	releaseHeartbeat := make(chan struct{})
	var releaseOnce sync.Once
	var payloadMu sync.Mutex
	var heartbeatPayloads []map[string]any

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		attempt := heartbeats.Add(1)
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		payloadMu.Lock()
		heartbeatPayloads = append(heartbeatPayloads, payload)
		payloadMu.Unlock()
		if attempt == 1 {
			close(heartbeatStarted)
			select {
			case <-releaseHeartbeat:
			case <-r.Context().Done():
				return
			}
		}
		if failHeartbeat.Load() {
			http.Error(w, "brain unavailable token "+secret+"\nsecond line", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/api/v1/telemetry/report", func(w http.ResponseWriter, r *http.Request) {
		telemetryCalls.Add(1)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/api/v1/telemetry/commands/batch", func(w http.ResponseWriter, r *http.Request) {
		commandCalls.Add(1)
		_, _ = w.Write([]byte(`[]`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.ReportURL = server.URL + "/api/v1/telemetry/report"
	cfg.ReportBatchURL = server.URL + "/api/v1/telemetry/report"
	cfg.HeartbeatInterval = 25 * time.Millisecond
	cfg.TelemetryInterval = 25 * time.Millisecond
	tokenPath := filepath.Join(t.TempDir(), "token.json")
	saveToken(t, tokenPath, identity.Token{Token: secret, DeviceID: "device-1", ServerURL: cfg.RegisterURL})
	client := transport.New(server.Client())
	client.MaxAttempts = 1
	a := New(cfg, identity.NewStore(tokenPath), client, fakeCollector{}, testLogger())

	previousPoll := commandPollInterval
	commandPollInterval = 25 * time.Millisecond
	defer func() { commandPollInterval = previousPoll }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- a.Run(ctx) }()

	select {
	case <-heartbeatStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("first heartbeat did not start")
	}
	// While the first heartbeat is blocked, the independent loops must still
	// send telemetry and poll commands.
	deadline := time.Now().Add(2 * time.Second)
	for telemetryCalls.Load() == 0 || commandCalls.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("loops blocked by heartbeat: telemetry=%d commands=%d", telemetryCalls.Load(), commandCalls.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	releaseOnce.Do(func() { close(releaseHeartbeat) })

	// Wait for at least one failed heartbeat to be exposed with a sanitized,
	// single-line error that does not echo the agent token.
	deadline = time.Now().Add(3 * time.Second)
	var errText string
	var failures int64
	for {
		caps := a.capabilities()
		failures, _ = caps["heartbeat_failures"].(int64)
		errText, _ = caps["last_heartbeat_error"].(string)
		if failures >= 1 && errText != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("heartbeat failure not exposed: failures=%d error=%q", failures, errText)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if strings.Contains(errText, secret) {
		t.Fatalf("heartbeat error leaked token: %q", errText)
	}
	if strings.ContainsAny(errText, "\r\n\t") {
		t.Fatalf("heartbeat error is not single-line: %q", errText)
	}
	if !strings.Contains(errText, "500") {
		t.Fatalf("heartbeat error lost status detail: %q", errText)
	}
	if state := a.sensorState(); state["heartbeat_failures"] != failures || state["last_heartbeat_error"] != errText {
		t.Fatalf("sensor state delivery mismatch: %v/%v", state["heartbeat_failures"], state["last_heartbeat_error"])
	}

	failHeartbeat.Store(false)
	deadline = time.Now().Add(3 * time.Second)
	for {
		caps := a.capabilities()
		okUnix, _ := caps["last_heartbeat_ok_unix"].(int64)
		lastErr, _ := caps["last_heartbeat_error"].(string)
		telemetryUnix, _ := caps["last_telemetry_ok_unix"].(int64)
		if okUnix > 0 && lastErr == "" && telemetryUnix > 0 {
			if got, _ := caps["heartbeat_failures"].(int64); got < 1 {
				t.Fatalf("heartbeat_failures reset after recovery: %v", caps["heartbeat_failures"])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("heartbeat did not recover: ok=%d error=%q telemetry=%d", okUnix, lastErr, telemetryUnix)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// A recovered heartbeat payload must carry the cumulative failure count so
	// Brain can distinguish a transient outage from a permanently silent host.
	deadline = time.Now().Add(2 * time.Second)
	for {
		payloadMu.Lock()
		found := false
		for _, payload := range heartbeatPayloads {
			caps, _ := payload["capabilities"].(map[string]any)
			if caps == nil {
				caps = payload
			}
			if f, _ := caps["heartbeat_failures"].(float64); f >= 1 {
				if errField, _ := caps["last_heartbeat_error"].(string); errField == "" {
					found = true
					break
				}
			}
		}
		payloadMu.Unlock()
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no recovered heartbeat payload with failure history")
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run returned error on cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop after context cancel")
	}
	if telemetryCalls.Load() == 0 || commandCalls.Load() == 0 {
		t.Fatalf("telemetry/commands were not exercised: %d/%d", telemetryCalls.Load(), commandCalls.Load())
	}
}

// TestCapabilitiesExposeSanitizedSensorHealth locks the Brain-persisted
// capability fields for sensor startup failures and delivery errors.
func TestCapabilitiesExposeSanitizedSensorHealth(t *testing.T) {
	const secret = "spool-secret"
	cfg := testConfig("http://127.0.0.1:1")
	a := New(cfg, identity.NewStore(filepath.Join(t.TempDir(), "token.json")),
		transport.New(nil), fakeCollector{}, testLogger())
	a.client.SetCredentials(secret, "device-1", "")

	a.declareSensorFailure("ebpf", errors.New("collector exited\nwith token "+secret+" "+strings.Repeat("x", 300)))
	a.noteHeartbeat(errors.New("post failed: Bearer " + secret + "\nsecond line"))
	a.noteTelemetry(errors.New("outbox full: " + secret))

	caps := a.capabilities()
	if caps["sensor_start_failures"] != 1 {
		t.Fatalf("sensor_start_failures = %v (%T), want 1", caps["sensor_start_failures"], caps["sensor_start_failures"])
	}
	detail, _ := caps["last_error"].(string)
	if detail == "" || !strings.Contains(detail, "ebpf: collector exited") {
		t.Fatalf("last_error = %q", detail)
	}
	if strings.Contains(detail, secret) || strings.ContainsAny(detail, "\r\n\t") {
		t.Fatalf("last_error not sanitized: %q", detail)
	}
	if utf8.RuneCountInString(detail) > 243 || !strings.HasSuffix(detail, "...") {
		t.Fatalf("last_error not bounded: len=%d %q", utf8.RuneCountInString(detail), detail)
	}
	if caps["heartbeat_failures"] != int64(1) {
		t.Fatalf("heartbeat_failures = %v (%T)", caps["heartbeat_failures"], caps["heartbeat_failures"])
	}
	heartbeatErr, _ := caps["last_heartbeat_error"].(string)
	if heartbeatErr == "" || strings.Contains(heartbeatErr, secret) || strings.ContainsAny(heartbeatErr, "\r\n\t") {
		t.Fatalf("last_heartbeat_error not sanitized: %q", heartbeatErr)
	}
	if caps["telemetry_failures"] != int64(1) {
		t.Fatalf("telemetry_failures = %v (%T)", caps["telemetry_failures"], caps["telemetry_failures"])
	}
	telemetryErr, _ := caps["last_telemetry_error"].(string)
	if telemetryErr == "" || strings.Contains(telemetryErr, secret) {
		t.Fatalf("last_telemetry_error not sanitized: %q", telemetryErr)
	}
	if caps["last_heartbeat_ok_unix"] != int64(0) || caps["last_telemetry_ok_unix"] != int64(0) {
		t.Fatalf("ok timestamps set after failures: %v/%v", caps["last_heartbeat_ok_unix"], caps["last_telemetry_ok_unix"])
	}
	state := a.sensorState()
	if state["heartbeat_failures"] != int64(1) || state["last_heartbeat_error"] != heartbeatErr || state["last_error"] != detail {
		t.Fatalf("sensor state mismatch: %v/%v/%v", state["heartbeat_failures"], state["last_heartbeat_error"], state["last_error"])
	}

	a.noteHeartbeat(nil)
	a.noteTelemetry(nil)
	caps = a.capabilities()
	if caps["last_heartbeat_error"] != "" || caps["last_telemetry_error"] != "" {
		t.Fatalf("errors not cleared after success: %q/%q", caps["last_heartbeat_error"], caps["last_telemetry_error"])
	}
	if hb, _ := caps["last_heartbeat_ok_unix"].(int64); hb == 0 {
		t.Fatalf("last_heartbeat_ok_unix = %v", caps["last_heartbeat_ok_unix"])
	}
	if tm, _ := caps["last_telemetry_ok_unix"].(int64); tm == 0 {
		t.Fatalf("last_telemetry_ok_unix = %v", caps["last_telemetry_ok_unix"])
	}
	if caps["heartbeat_failures"] != int64(1) || caps["telemetry_failures"] != int64(1) {
		t.Fatalf("failure counters must be cumulative: %v/%v", caps["heartbeat_failures"], caps["telemetry_failures"])
	}
}

func TestSanitizeAgentTextBoundsAndRedacts(t *testing.T) {
	in := "first line\r\n\tsecond token=spool-secret " + strings.Repeat("y", 400)
	out := sanitizeAgentText(in, "spool-secret")
	if strings.Contains(out, "spool-secret") || !strings.Contains(out, "[redacted]") {
		t.Fatalf("secret redaction mismatch: %q", out[:minInt(len(out), 80)])
	}
	if strings.ContainsAny(out, "\r\n\t") {
		t.Fatalf("control characters remain: %q", out)
	}
	if utf8.RuneCountInString(out) > 243 || !strings.HasSuffix(out, "...") {
		t.Fatalf("length = %d, want <= 243 with ellipsis", utf8.RuneCountInString(out))
	}
	if got := sanitizeAgentText("a  b\nc"); got != "a b c" {
		t.Fatalf("whitespace collapse = %q", got)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
