package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/outbox"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/spool"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/identity"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/kernel"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

func TestEnsureIdentitySensorEnrollmentFailureLeavesNoIdentity(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/v1/enroll/enroll" {
			t.Errorf("unexpected enroll path %s", r.URL.Path)
		}
		http.Error(w, `{"detail":"invalid or expired enrollment token"}`, http.StatusForbidden)
	}))
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.GuardEnrollURL = server.URL + "/api/v1/enroll/enroll"
	cfg.EnrollKey = "expired-token"
	tokenPath := filepath.Join(t.TempDir(), "token.json")
	client := transport.New(server.Client())
	client.MaxAttempts = 1
	a := New(cfg, identity.NewStore(tokenPath), client, fakeCollector{}, testLogger())

	err := a.EnsureIdentity(context.Background())
	if err == nil || !strings.Contains(err.Error(), "enrollment") {
		t.Fatalf("EnsureIdentity error = %v, want enrollment failure", err)
	}
	if calls != 1 {
		t.Fatalf("enroll calls = %d, want 1", calls)
	}
	if _, statErr := os.Stat(tokenPath); !os.IsNotExist(statErr) {
		t.Fatalf("failed enrollment left identity file: %v", statErr)
	}
	if client.AgentID != "" || client.Token != "" {
		t.Fatalf("failed enrollment set credentials: id=%q token=%q", client.AgentID, client.Token)
	}
}

func TestEnsureIdentitySensorRejectsChangedServerPin(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"agent_id":"new","agent_secret":"new"}`))
	}))
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.GuardEnrollURL = server.URL + "/api/v1/enroll/enroll"
	cfg.EnrollKey = "enroll-key"
	tokenPath := filepath.Join(t.TempDir(), "token.json")
	oldToken := identity.Token{Token: "old-token", DeviceID: "old-device", ServerURL: "https://other.example/api/v1"}
	if err := identity.NewStore(tokenPath).Save(oldToken); err != nil {
		t.Fatal(err)
	}
	client := transport.New(server.Client())
	client.MaxAttempts = 1
	a := New(cfg, identity.NewStore(tokenPath), client, fakeCollector{}, testLogger())

	err := a.EnsureIdentity(context.Background())
	if err == nil || !strings.Contains(err.Error(), "server cambiato") {
		t.Fatalf("EnsureIdentity error = %v, want server pin mismatch", err)
	}
	if calls != 0 {
		t.Fatalf("changed server pin reached enrollment %d times", calls)
	}
	got, loadErr := identity.NewStore(tokenPath).Load()
	if loadErr != nil || got != oldToken {
		t.Fatalf("stored identity changed: got=%+v err=%v", got, loadErr)
	}
	if client.AgentID != "" || client.Token != "" {
		t.Fatalf("rejected pin set credentials: id=%q token=%q", client.AgentID, client.Token)
	}
}

func TestSensorHeartbeatWithoutSummaryReportsFallbackAndHidesSecret(t *testing.T) {
	var mu sync.Mutex
	var payload map[string]any
	var rawBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("heartbeat body: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Errorf("heartbeat decode: %v", err)
		}
		mu.Lock()
		rawBody = string(body)
		payload = decoded
		mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()

	cfg := testConfig(server.URL)
	a := newWiringAgent(t, cfg, transport.New(server.Client()), nil)
	// No bootstrap summary: a sensor host must still say fallback, never a
	// healthy/empty sensor state.
	if err := a.sendHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got := payload
	body := rawBody
	mu.Unlock()
	if got == nil {
		t.Fatal("heartbeat not received")
	}
	sensor, ok := got["sensor"].(map[string]any)
	if !ok || sensor["mode"] != kernel.SensorFallback {
		t.Fatalf("sensor = %+v, want mode=fallback", got["sensor"])
	}
	caps, ok := got["capabilities"].(map[string]any)
	if !ok || caps["sensor_mode"] != kernel.SensorFallback || caps["telemetry"] != true {
		t.Fatalf("capabilities = %+v", got["capabilities"])
	}
	if strings.Contains(body, "spool-secret") {
		t.Fatal("heartbeat payload leaked the device credential")
	}

	failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "brain down", http.StatusServiceUnavailable)
	}))
	defer failServer.Close()
	failCfg := testConfig(failServer.URL)
	aFail := newWiringAgent(t, failCfg, transport.New(failServer.Client()), nil)
	if err := aFail.sendHeartbeat(context.Background()); err == nil || !strings.Contains(err.Error(), "heartbeat") {
		t.Fatalf("failed heartbeat error = %v, want heartbeat failure", err)
	}
}

func TestHandleEBPFFailureWithoutAuditdLeavesAuditdFalse(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.AuditdEnabled = false
	a := newWiringAgent(t, cfg, nil, nil)
	a.setSensorSummary(map[string]any{"mode": kernel.SensorEBPF, "ebpf": true, "auditd": false})

	a.handleEBPFFailure(context.Background(), errors.New("collector exited"))

	sensor := a.sensorState()
	if sensor["mode"] != kernel.SensorFallback {
		t.Fatalf("mode = %v, want fallback", sensor["mode"])
	}
	if sensor["ebpf"] != false {
		t.Fatalf("ebpf = %v, want false", sensor["ebpf"])
	}
	if sensor["auditd"] != false {
		t.Fatalf("auditd = %v, want false with auditd disabled", sensor["auditd"])
	}
	if sensor["sensor_start_failures"] != 1 {
		t.Fatalf("sensor_start_failures = %v, want 1", sensor["sensor_start_failures"])
	}
	if detail, _ := sensor["last_error"].(string); !strings.Contains(detail, "ebpf: collector exited") {
		t.Fatalf("last_error = %q", detail)
	}
	a.auditMu.Lock()
	started := a.auditStarted
	a.auditMu.Unlock()
	if started {
		t.Fatal("auditd tailer started while auditd was disabled")
	}
}

func TestStreamEBPFCollectorCleanExitEmitsThenDeclaresFallback(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AEGIS_FAKE_EBPF_COLLECTOR", "clean-exit")
	cfg := testConfig("http://127.0.0.1:1")
	cfg.EBPFCollector = exe
	cfg.EBPFObj = ""
	cfg.AuditdEnabled = false
	a := newWiringAgent(t, cfg, nil, nil)
	a.setSensorSummary(map[string]any{"mode": kernel.SensorEBPF, "ebpf": true, "auditd": false})
	sender := &wiringSender{}
	a.guardOutbox = outbox.New(sender, nil, testLogger())

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		a.streamEBPF(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("streamEBPF did not stop after the collector exited")
	}
	if err := a.guardOutbox.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := sender.decoded(t)
	if len(events) != 1 {
		t.Fatalf("events = %+v, want one PROCESS_CREATED", events)
	}
	event := events[0]
	if event["event_type"] != "PROCESS_CREATED" || event["process_name"] != "curl" ||
		event["process_path"] != "/usr/bin/curl" || event["provenance"] != "ebpf" {
		t.Fatalf("event = %+v", event)
	}
	sensor := a.sensorState()
	if sensor["mode"] != kernel.SensorFallback || sensor["auditd"] != false {
		t.Fatalf("sensor after clean collector exit = %+v", sensor)
	}
	if sensor["sensor_start_failures"] != 1 {
		t.Fatalf("sensor_start_failures = %v, want 1", sensor["sensor_start_failures"])
	}
	if detail, _ := sensor["last_error"].(string); !strings.Contains(detail, "collector terminato senza errore") {
		t.Fatalf("last_error = %q, want clean-exit failure", detail)
	}
}

func TestSensorStateExposesDroppedEventsAndFlowFailures(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.SpoolFile = filepath.Join(t.TempDir(), "events.spool")
	cfg.SpoolMaxBytes = 64
	a := newWiringAgent(t, cfg, nil, nil)
	sp, err := spool.New(cfg.SpoolFile, a.client.Token, cfg.SpoolMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	out := outbox.New(&wiringSender{err: &transport.HTTPError{StatusCode: http.StatusInternalServerError}}, sp, testLogger())
	a.guardOutbox = out
	for i := 0; i < 3; i++ {
		a.emitSensorReport(map[string]any{
			"agent_id": "device-wire", "event_type": "PROCESS_CREATED",
			"pid": i + 1, "process_name": strings.Repeat("x", 200),
		})
	}
	if err := out.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if stats := out.Stats(); stats.Dropped != 3 || stats.Failed != 3 {
		t.Fatalf("outbox stats = %+v, want dropped=3 failed=3 at the spool cap", stats)
	}
	a.flowTable = flow.NewTable(4, func(flow.Record) {})
	a.flowDropped.Add(2)
	state := a.sensorState()
	if state["outbox_dropped"] != uint64(3) || state["outbox_failed"] != uint64(3) {
		t.Fatalf("sensor outbox counters = %+v", state)
	}
	if state["flow_dropped"] != int64(2) {
		t.Fatalf("flow_dropped = %v (%T), want 2", state["flow_dropped"], state["flow_dropped"])
	}
}
