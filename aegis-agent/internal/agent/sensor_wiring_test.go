package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/budget"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/etw"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/fim"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/outbox"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/spool"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/kernel"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

// wiringSender is a local outbox.Sender that records and optionally fails
// deliveries. It keeps the agent tests independent of HTTP retry timing.
type wiringSender struct {
	mu       sync.Mutex
	received [][]byte
	err      error
}

func (s *wiringSender) SendBatch(_ context.Context, events [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	for _, payload := range events {
		s.received = append(s.received, append([]byte(nil), payload...))
	}
	return nil
}

func (s *wiringSender) SendOne(ctx context.Context, payload []byte) error {
	return s.SendBatch(ctx, [][]byte{payload})
}

func (s *wiringSender) decoded(t *testing.T) []map[string]any {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]map[string]any, 0, len(s.received))
	for _, raw := range s.received {
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("payload non parsabile: %v (%s)", err, raw)
		}
		out = append(out, payload)
	}
	return out
}

func wiringConfig(serverURL string, profile config.Profile) config.Config {
	cfg := testConfig(serverURL)
	cfg.Profile = profile
	cfg.ReportURL = serverURL + "/api/v1/telemetry/report"
	cfg.ReportBatchURL = serverURL + "/api/v1/telemetry/report/batch"
	return cfg
}

func newWiringAgent(t *testing.T, cfg config.Config, client *transport.Client, logger *slog.Logger) *Agent {
	t.Helper()
	if logger == nil {
		logger = testLogger()
	}
	if client == nil {
		client = transport.New(nil)
	}
	client.MaxAttempts = 1
	client.SetCredentials("spool-secret", "device-wire", "")
	a := New(cfg, nil, client, fakeCollector{}, logger)
	a.cfg.ReportURL = cfg.ReportURL
	a.cfg.ReportBatchURL = cfg.ReportBatchURL
	a.cfg.SpoolFile = cfg.SpoolFile
	return a
}

func wantNumber(t *testing.T, payload map[string]any, key string, want float64) {
	t.Helper()
	got, ok := payload[key].(float64)
	if !ok || got != want {
		t.Fatalf("%s = %v (%T), want %v", key, payload[key], payload[key], want)
	}
}

func TestSensorReportBudgetSamplingDropAndLogs(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	cfg := testConfig("http://127.0.0.1:1")
	cfg.SpoolFile = filepath.Join(t.TempDir(), "events.spool")
	a := newWiringAgent(t, cfg, transport.New(nil), logger)
	a.guardBudget = budget.New(3, 1<<20)
	sender := &wiringSender{}
	a.guardOutbox = outbox.New(sender, nil, logger)

	for i := 1; i <= 10; i++ {
		a.emitSensorReport(map[string]any{
			"agent_id": "device-wire", "event_type": "PROCESS_CREATED",
			"pid": i, "process_name": "burst",
		})
	}
	if err := a.guardOutbox.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := sender.decoded(t)
	if len(events) != 4 {
		t.Fatalf("queued %d events, want 4 (3 whole + 1 sampled)", len(events))
	}
	for i, ev := range events {
		if ev["event_type"] != "PROCESS_CREATED" {
			t.Fatalf("event %d type = %v", i, ev["event_type"])
		}
		if i == 3 {
			if ev["sampling"] != "sampled:1-in-4" {
				t.Fatalf("sampled event = %+v, want sampling=sampled:1-in-4", ev)
			}
			continue
		}
		if _, marked := ev["sampling"]; marked {
			t.Fatalf("event %d marked under budget: %+v", i, ev)
		}
	}
	snap := a.guardBudget.Snapshot()
	if snap.Events != 3 || snap.Dropped != 7 || snap.MaxBytes != 1<<20 {
		t.Fatalf("budget snapshot = %+v", snap)
	}
	logText := logs.String()
	for _, want := range []string{
		"event over the volume budget, dropped",
		"event over the volume budget, sampling",
		"sampled:1-in-4",
		"PROCESS_CREATED",
	} {
		if !strings.Contains(logText, want) {
			t.Fatalf("log missing %q:\n%s", want, logText)
		}
	}
	state := a.sensorState()
	if state["budget_events"] != 3 || state["budget_dropped"] != 7 ||
		state["outbox_received"] != uint64(4) || state["outbox_sent"] != uint64(4) {
		t.Fatalf("sensor state counters = %+v", state)
	}
}

func TestSensorReportBudgetByteAxis(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	cfg := testConfig("http://127.0.0.1:1")
	a := newWiringAgent(t, cfg, transport.New(nil), logger)
	a.guardBudget = budget.New(1000, 64)
	sender := &wiringSender{}
	a.guardOutbox = outbox.New(sender, nil, logger)

	for i := 0; i < 4; i++ {
		a.emitSensorReport(map[string]any{
			"event_type":   "PROCESS_CREATED",
			"pid":          i + 1,
			"process_name": strings.Repeat("x", 128),
		})
	}
	if err := a.guardOutbox.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := sender.decoded(t)
	if len(events) != 1 || events[0]["sampling"] != "sampled:1-in-4" {
		t.Fatalf("byte budget events = %+v, want one sampled event", events)
	}
	if snap := a.guardBudget.Snapshot(); snap.Events != 0 || snap.Dropped != 4 || snap.MaxBytes != 64 {
		t.Fatalf("byte budget snapshot = %+v", snap)
	}
	if !strings.Contains(logs.String(), "event over the volume budget, dropped") {
		t.Fatalf("byte budget drop was not logged:\n%s", logs.String())
	}
}

func TestKernelSensorReportsUseBudgetAndOutbox(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	a := newWiringAgent(t, cfg, transport.New(nil), nil)
	sender := &wiringSender{}
	a.guardOutbox = outbox.New(sender, nil, testLogger())

	now := time.Now()
	a.emitKernelModuleChanges([]kernel.ModuleChange{{Name: "test_mod", Action: "added"}}, 7)

	ebpfLine := `{"schema_version":2,"event_type":"PROCESS_CREATED","pid":4242,"ppid":1,"uid":1000,"comm":"curl","filename":"/usr/bin/curl","ts_ns":1710000000123456789,"boot_id":"boot-a"}`
	ebpfCache := kernel.NewSeenCache(5*time.Second, 100)
	a.handleEBPFLine(ebpfLine, ebpfCache, now)
	a.handleEBPFLine(ebpfLine, ebpfCache, now)

	auditEvent, err := kernel.ParseAuditRecord([]string{
		`type=SYSCALL msg=audit(1710000000.123:42): arch=c000003e syscall=59 success=yes exit=0 a0="/usr/bin/curl" pid=4243 ppid=1 uid=1000 auid=1000 exe="/usr/bin/curl"`,
		`type=EXECVE msg=audit(1710000000.123:42): argc=1 a0="curl"`,
	})
	if err != nil || auditEvent == nil {
		t.Fatalf("audit parse: event=%v err=%v", auditEvent, err)
	}
	auditCache := kernel.NewSeenCache(5*time.Second, 100)
	a.handleAuditdEvents([]map[string]any{auditEvent}, auditCache, now)
	a.handleAuditdEvents([]map[string]any{auditEvent}, auditCache, now)

	if err := a.guardOutbox.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := sender.decoded(t)
	if len(events) != 3 {
		t.Fatalf("events = %+v, want kernel module + eBPF + auditd", events)
	}
	byTypeProvenance := make(map[string]map[string]any, len(events))
	for _, ev := range events {
		key := ev["event_type"].(string) + ":" + mapString(ev["provenance"])
		byTypeProvenance[key] = ev
	}
	module := byTypeProvenance["KERNEL_MODULE_CHANGE:proc-modules"]
	if module == nil || module["module_name"] != "test_mod" || module["module_action"] != "added" ||
		module["module_count"] != float64(7) {
		t.Fatalf("kernel module event = %+v", module)
	}
	if _, hasPID := module["pid"]; hasPID {
		t.Fatalf("kernel module event unexpectedly carries pid: %+v", module)
	}
	ebpf := byTypeProvenance["PROCESS_CREATED:ebpf"]
	if ebpf == nil || ebpf["pid"] != float64(4242) || ebpf["process_path"] != "/usr/bin/curl" {
		t.Fatalf("eBPF event = %+v", ebpf)
	}
	audit := byTypeProvenance["PROCESS_CREATED:auditd"]
	if audit == nil || audit["pid"] != float64(4243) || audit["process_path"] != "/usr/bin/curl" {
		t.Fatalf("auditd event = %+v", audit)
	}
}

func TestSensorReportSpoolAndReplay(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	var mu sync.Mutex
	var received []map[string]any
	mux := http.NewServeMux()
	handle := func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "brain down", http.StatusInternalServerError)
			return
		}
		var payload []map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, payload...)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}
	mux.HandleFunc("/api/v1/telemetry/report/batch", handle)
	mux.HandleFunc("/api/v1/telemetry/report", func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if fail.Load() {
			http.Error(w, "brain down", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		received = append(received, payload)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	cfg := wiringConfig(server.URL, config.ProfileSensor)
	cfg.SpoolFile = filepath.Join(t.TempDir(), "events.spool")
	cfg.SpoolMaxBytes = 1 << 20
	client := transport.New(server.Client())
	a := newWiringAgent(t, cfg, client, nil)
	a.guardBudget = budget.New(3, 1<<20)
	sp, err := spool.New(cfg.SpoolFile, a.client.Token, cfg.SpoolMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	out := outbox.New(&guardSender{
		client: a.client, reportURL: cfg.ReportURL, batchURL: cfg.ReportBatchURL,
	}, sp, testLogger())
	a.guardOutbox = out

	for i := 1; i <= 10; i++ {
		a.emitSensorReport(map[string]any{
			"agent_id": "device-wire", "event_type": "PROCESS_CREATED", "pid": i,
		})
	}
	if err := out.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	stats := out.Stats()
	if stats.Received != 4 || stats.Spooled != 4 || stats.Failed != 4 || stats.Sent != 0 {
		t.Fatalf("outbox stats after outage = %+v", stats)
	}
	spooled, err := sp.ReadAll()
	if err != nil || len(spooled) != 4 {
		t.Fatalf("spool after outage: err=%v records=%d", err, len(spooled))
	}
	rawSpool, err := os.ReadFile(cfg.SpoolFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawSpool, []byte("PROCESS_CREATED")) {
		t.Fatal("spool file contains plaintext payload")
	}
	mu.Lock()
	if len(received) != 0 {
		t.Fatalf("server received %d events while down", len(received))
	}
	mu.Unlock()
	state := a.sensorState()
	if state["outbox_spooled"] != uint64(4) || state["outbox_failed"] != uint64(4) ||
		state["budget_dropped"] != 7 || state["outbox_received"] != uint64(4) {
		t.Fatalf("sensor state during outage = %+v", state)
	}

	fail.Store(false)
	if err := out.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	stats = out.Stats()
	if stats.Sent != 4 || stats.Replayed != 4 {
		t.Fatalf("outbox stats after replay = %+v", stats)
	}
	remaining, err := sp.ReadAll()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("spool after replay: err=%v records=%d", err, len(remaining))
	}
	mu.Lock()
	got := append([]map[string]any(nil), received...)
	mu.Unlock()
	if len(got) != 4 {
		t.Fatalf("server received %d events, want 4", len(got))
	}
	sampled := 0
	for _, ev := range got {
		if ev["sampling"] == "sampled:1-in-4" {
			sampled++
		}
	}
	if sampled != 1 {
		t.Fatalf("replayed sampled=%d, want 1: %+v", sampled, got)
	}
}

func TestSensorSpoolCorruptionCounted(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.SpoolFile = filepath.Join(t.TempDir(), "events.spool")
	a := newWiringAgent(t, cfg, transport.New(nil), nil)
	sp, err := spool.New(cfg.SpoolFile, a.client.Token, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Append([]byte(`{"event_type":"PROCESS_CREATED"}`)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfg.SpoolFile)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xff
	if err := os.WriteFile(cfg.SpoolFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	out := outbox.New(&wiringSender{}, sp, testLogger())
	a.guardOutbox = out
	if err := out.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out.Stats().Corrupted != 1 {
		t.Fatalf("outbox corrupted = %d, want 1", out.Stats().Corrupted)
	}
	if _, err := os.Stat(cfg.SpoolFile + ".corrupt"); err != nil {
		t.Fatalf("corrupt spool was not quarantined: %v", err)
	}
	if got := a.sensorState()["outbox_corrupted"]; got != uint64(1) {
		t.Fatalf("outbox_corrupted = %v, want 1", got)
	}
}

func TestSensorHeartbeatPayloadCarriesCounters(t *testing.T) {
	var mu sync.Mutex
	var heartbeat map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("heartbeat decode: %v", err)
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		mu.Lock()
		heartbeat = payload
		mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.SpoolFile = filepath.Join(t.TempDir(), "events.spool")
	a := newWiringAgent(t, cfg, transport.New(server.Client()), nil)
	a.guardBudget = budget.New(2, 1<<20)
	sp, err := spool.New(cfg.SpoolFile, a.client.Token, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	out := outbox.New(&wiringSender{err: &transport.HTTPError{StatusCode: http.StatusInternalServerError}}, sp, testLogger())
	a.guardOutbox = out
	for i := 0; i < 5; i++ {
		a.emitSensorReport(map[string]any{
			"event_type": "PROCESS_CREATED", "pid": i + 1,
		})
	}
	if err := out.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.declareSensorFailure("ebpf", context.DeadlineExceeded)
	if err := a.sendHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	payload := heartbeat
	mu.Unlock()
	if payload == nil {
		t.Fatal("heartbeat not received")
	}
	if payload["device_id"] != "device-wire" {
		t.Fatalf("device_id = %v", payload["device_id"])
	}
	sensor, ok := payload["sensor"].(map[string]any)
	if !ok {
		t.Fatalf("sensor payload missing: %+v", payload)
	}
	if sensor["mode"] != kernel.SensorFallback {
		t.Fatalf("sensor.mode = %v", sensor["mode"])
	}
	wantNumber(t, sensor, "sensor_start_failures", 1)
	wantNumber(t, sensor, "budget_events", 2)
	wantNumber(t, sensor, "budget_dropped", 3)
	wantNumber(t, sensor, "budget_max_events", 2)
	wantNumber(t, sensor, "budget_max_bytes", 1<<20)
	wantNumber(t, sensor, "outbox_received", 2)
	wantNumber(t, sensor, "outbox_spooled", 2)
	wantNumber(t, sensor, "outbox_failed", 2)
	wantNumber(t, sensor, "outbox_replayed", 0)
	if lastError, _ := sensor["last_error"].(string); !strings.Contains(lastError, "ebpf") {
		t.Fatalf("last_error = %v, want ebpf detail", sensor["last_error"])
	}
	caps, ok := payload["capabilities"].(map[string]any)
	if !ok || caps["sensor_mode"] != kernel.SensorFallback || caps["telemetry"] != true {
		t.Fatalf("capabilities = %+v", payload["capabilities"])
	}
}

func TestGuardHeartbeatCarriesETWAndFIMCounters(t *testing.T) {
	var mu sync.Mutex
	var heartbeat map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/telemetry/report/batch" {
			t.Errorf("unexpected report path %s", r.URL.Path)
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		var batch []map[string]any
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Errorf("batch decode: %v", err)
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		for _, payload := range batch {
			if payload["event_type"] == "AGENT_HEARTBEAT" {
				mu.Lock()
				heartbeat = payload
				mu.Unlock()
			}
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()

	cfg := wiringConfig(server.URL, config.ProfileUnified)
	cfg.Mode = config.ModeFull
	cfg.SpoolFile = filepath.Join(t.TempDir(), "events.spool")
	client := transport.New(server.Client())
	a := newWiringAgent(t, cfg, client, nil)
	a.guardCaps = map[string]any{
		"agent_type": "unified", "fim": true, "etw_kernel_telemetry": false,
		"process_provenance": "toolhelp",
	}
	a.sensorSummary = map[string]any{"mode": kernel.SensorFallback}

	if monitor, err := fim.New("device-wire", "Linux", "test", "test-host", nil, testLogger()); err == nil {
		monitor.Start(context.Background())
		a.guardFIM = monitor
		monitor.Close()
	}
	source := etw.New("device-wire", "Windows", "test", true, "relative-etw.exe", false)
	supervisor := etw.NewSupervisor(source, nil, testLogger())
	etwCtx, cancelETW := context.WithCancel(context.Background())
	supervisor.Start(etwCtx)
	deadline := time.Now().Add(2 * time.Second)
	for supervisor.StartFailures() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	supervisor.Stop()
	cancelETW()
	if supervisor.StartFailures() < 1 {
		t.Fatal("ETW start failure was not counted")
	}
	a.guardETW = supervisor

	snapshot := a.sensorSnapshot()
	if snapshot["etw_start_failures"] != 1 {
		t.Fatalf("snapshot etw_start_failures = %v", snapshot["etw_start_failures"])
	}
	if snapshot["fim_watcher_errors"] != 0 {
		t.Fatalf("snapshot fim_watcher_errors = %v", snapshot["fim_watcher_errors"])
	}
	if snapshot["fim"] != false {
		t.Fatalf("closed FIM still reported available: %v", snapshot["fim"])
	}
	caps := a.capabilities()
	if caps["etw_start_failures"] != 1 || caps["etw_kernel_telemetry"] != false ||
		caps["fim"] != false || caps["fim_watcher_errors"] != 0 {
		t.Fatalf("capabilities = %+v", caps)
	}
	if _, leaked := caps["fim_last_error"]; leaked {
		t.Fatalf("raw FIM error leaked into capabilities: %+v", caps)
	}

	out := outbox.New(&guardSender{
		client: a.client, reportURL: cfg.ReportURL, batchURL: cfg.ReportBatchURL,
	}, nil, testLogger())
	a.guardOutbox = out
	if err := a.sendGuardHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := out.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	payload := heartbeat
	mu.Unlock()
	if payload == nil {
		t.Fatal("Guard heartbeat not received")
	}
	sensor, ok := payload["sensor"].(map[string]any)
	if !ok {
		t.Fatalf("heartbeat sensor missing: %+v", payload)
	}
	wantNumber(t, sensor, "etw_start_failures", 1)
	wantNumber(t, sensor, "fim_watcher_errors", 0)
	if sensor["fim"] != false || sensor["etw"] != false {
		t.Fatalf("heartbeat live health = fim:%v etw:%v", sensor["fim"], sensor["etw"])
	}
	if reason, _ := sensor["etw_last_reason"].(string); reason == "" {
		t.Fatalf("etw_last_reason missing: %+v", sensor)
	}
	if _, leaked := sensor["fim_last_error"]; leaked {
		t.Fatalf("raw FIM error leaked into heartbeat: %+v", sensor)
	}
	hbCaps, _ := payload["capabilities"].(map[string]any)
	wantNumber(t, hbCaps, "etw_start_failures", 1)
	wantNumber(t, hbCaps, "fim_watcher_errors", 0)
	if hbCaps["fim"] != false || hbCaps["etw_kernel_telemetry"] != false {
		t.Fatalf("heartbeat capabilities = %+v", hbCaps)
	}
}

func TestFlowSenderUsesBudgetAndOutboxInSensorProfile(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.Profile = config.ProfileSensor
	a := newWiringAgent(t, cfg, transport.New(nil), nil)
	a.guardBudget = budget.New(1, 1<<20)
	sender := &wiringSender{}
	a.guardOutbox = outbox.New(sender, nil, testLogger())

	if allowed, _ := a.admitSensorEvent("PROCESS_CREATED", 1); !allowed {
		t.Fatal("filling event refused under budget")
	}
	a.flowCh = make(chan flow.Record, 8)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.runFlowSender(ctx)
		close(done)
	}()
	rec := flow.Record{
		SrcIP: "10.0.0.1", SrcPort: 12345, DstIP: "10.0.0.2", DstPort: 443,
		Proto: "tcp", State: flow.StateEstablished, Sensor: flow.SensorProc,
		Direction: flow.DirOutbound, Bytes: 120, Packets: 2,
	}
	for i := 0; i < 4; i++ {
		a.flowCh <- rec
	}
	deadline := time.Now().Add(2 * time.Second)
	for a.guardOutbox.Stats().Received < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("flow sender did not stop")
	}
	if got := a.guardOutbox.Stats().Received; got != 1 {
		t.Fatalf("flow outbox received = %d, want 1 sampled event", got)
	}
	if err := a.guardOutbox.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := sender.decoded(t)
	if len(events) != 1 {
		t.Fatalf("flow events = %+v, want one sampled event", events)
	}
	if events[0]["event_type"] != "NETWORK_FLOW" || events[0]["sampling"] != "sampled:1-in-4" {
		t.Fatalf("flow event = %+v", events[0])
	}
	if snap := a.guardBudget.Snapshot(); snap.Events != 1 || snap.Dropped != 4 {
		t.Fatalf("flow budget snapshot = %+v", snap)
	}
}

func TestSensorEventsUseBudgetFallbackWithoutOutbox(t *testing.T) {
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()
	cfg := testConfig(server.URL)
	cfg.ReportURL = server.URL + "/api/v1/telemetry/report"
	a := newWiringAgent(t, cfg, transport.New(server.Client()), nil)
	a.guardBudget = budget.New(10, 1<<20)
	a.emitGuardEvent(event.Event{
		AgentID: "device-wire", EventType: "TEST_EVENT", Timestamp: time.Now().UTC(),
	})
	if posts.Load() != 1 {
		t.Fatalf("direct fallback posts = %d, want 1", posts.Load())
	}
}
