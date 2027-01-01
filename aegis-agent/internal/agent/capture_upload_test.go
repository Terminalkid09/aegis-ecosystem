package agent

import (
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/capture"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

func TestCaptureUploadEndpointDerivesFromConfiguredURLs(t *testing.T) {
	cases := []struct {
		cfg  config.Config
		id   string
		want string
	}{
		{
			cfg:  config.Config{CommandsURL: "https://brain.example/api/v1/telemetry/commands"},
			id:   "cap_abc",
			want: "https://brain.example/api/v1/capture/sessions/cap_abc/upload",
		},
		{
			cfg:  config.Config{GuardCommandsURL: "http://127.0.0.1:8000/api/v1/telemetry/commands"},
			id:   "cap_1",
			want: "http://127.0.0.1:8000/api/v1/capture/sessions/cap_1/upload",
		},
		{
			cfg:  config.Config{HeartbeatURL: "https://brain.example/api/v1/telemetry/heartbeat"},
			id:   "cap_x",
			want: "https://brain.example/api/v1/capture/sessions/cap_x/upload",
		},
		{
			cfg:  config.Config{HeartbeatURL: "http://127.0.0.1:8000/api/v1/heartbeat"},
			id:   "cap_legacy",
			want: "http://127.0.0.1:8000/api/v1/capture/sessions/cap_legacy/upload",
		},
		{cfg: config.Config{}, id: "cap_x", want: ""},
	}
	for _, tc := range cases {
		if got := captureUploadEndpoint(tc.cfg, tc.id); got != tc.want {
			t.Fatalf("endpoint = %q, want %q", got, tc.want)
		}
	}
}

func TestUploadCaptureSessionPostsCompletedFile(t *testing.T) {
	var gotPath, gotAuth, gotAgent string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotAgent = r.Header.Get("X-Agent-Id")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	dir := t.TempDir()
	mgr, err := capture.NewManager(filepath.Join(dir, "capture"))
	if err != nil {
		t.Fatal(err)
	}
	session, err := mgr.Start("cap_upload", "any", "analyst", "upload test", capture.ClampConfig(capture.Config{}))
	if err != nil {
		t.Fatal(err)
	}
	if !session.WriteFrame(time.Now(), []byte{1, 2, 3, 4}) {
		t.Fatal("frame not written")
	}
	if _, err := mgr.StopActive("cap_upload"); err != nil {
		t.Fatal(err)
	}
	pending := mgr.PendingUpload()
	if len(pending) != 1 {
		t.Fatalf("pending = %d", len(pending))
	}

	cfg := testConfig(server.URL)
	cfg.CommandsURL = server.URL + "/api/v1/telemetry/commands"
	client := transport.New(server.Client())
	client.SetCredentials("agent-token", "agent-uuid", "")
	client.MaxAttempts = 1
	agent := New(cfg, nil, client, fakeCollector{}, testLogger())
	if err := agent.uploadCaptureSession(context.Background(), pending[0]); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/v1/capture/sessions/cap_upload/upload" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotAuth != "Bearer agent-token" || gotAgent != "agent-uuid" {
		t.Fatalf("identity = %q/%q", gotAuth, gotAgent)
	}
	if !strings.Contains(string(gotBody), "cap_upload.pcap") || len(gotBody) < 24 {
		t.Fatalf("multipart body missing file (bytes=%d)", len(gotBody))
	}
	pcap, err := os.ReadFile(pending[0].Path())
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(pcap[:4]) != 0xa1b2c3d4 {
		t.Fatalf("bad pcap magic: %x", pcap[:4])
	}
	mgr.MarkUploaded("cap_upload")
	if _, err := os.Stat(pending[0].Path()); !os.IsNotExist(err) {
		t.Fatalf("local pcap still present after upload: %v", err)
	}
}

func TestHandleCaptureRingUploadUploadsLatestSegmentWithoutDeleting(t *testing.T) {
	var gotPath, gotAuth, gotAgent string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotAgent = r.Header.Get("X-Agent-Id")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	dir := t.TempDir()
	ringDir := filepath.Join(dir, "capture", "continuous")
	ring, err := capture.NewRing(ringDir, capture.RingConfig{
		SegmentDuration: time.Second, SegmentBytes: 2000, SegmentPackets: 100,
		MaxBytes: 4000, KeepSegments: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1700000000, 0)
	if !ring.WriteFrame(t0, make([]byte, 42)) {
		t.Fatal("ring frame not written")
	}
	ring.Tick(t0.Add(2 * time.Second))
	before := ring.Stats()
	beforeFiles, err := os.ReadDir(ringDir)
	if err != nil {
		t.Fatal(err)
	}

	cfg := testConfig(server.URL)
	cfg.CommandsURL = server.URL + "/api/v1/telemetry/commands"
	client := transport.New(server.Client())
	client.SetCredentials("agent-token", "agent-uuid", "")
	client.MaxAttempts = 1
	agent := New(cfg, nil, client, fakeCollector{}, testLogger())
	agent.captureRing.Store(ring)
	command := transport.Command{
		Command: "CAPTURE_RING_UPLOAD", SessionID: "cap_ring", Actor: "analyst",
		Reason: "ring upload test", MaxBytes: 4096,
	}
	detail, err := agent.handleCaptureCommand(context.Background(), command)
	if err != nil {
		t.Fatalf("ring upload: %v", err)
	}
	if !strings.Contains(detail, "session=cap_ring source=ring segment=ring-") || !strings.Contains(detail, "uploaded=true") {
		t.Fatalf("detail = %q", detail)
	}
	if gotPath != "/api/v1/capture/sessions/cap_ring/upload" {
		t.Fatalf("upload path = %q", gotPath)
	}
	if gotAuth != "Bearer agent-token" || gotAgent != "agent-uuid" {
		t.Fatalf("identity = %q/%q", gotAuth, gotAgent)
	}
	if !strings.Contains(string(gotBody), "ring-20231114T221320.000000000Z-000001.pcap") {
		t.Fatalf("multipart body missing ring segment name (bytes=%d)", len(gotBody))
	}
	if afterFiles, err := os.ReadDir(ringDir); err != nil || len(afterFiles) != len(beforeFiles) {
		t.Fatalf("ring files changed after upload: before=%d after=%d err=%v", len(beforeFiles), len(afterFiles), err)
	}
	if _, err := os.Stat(filepath.Join(ringDir, "ring-20231114T221320.000000000Z-000001.pcap")); err != nil {
		t.Fatalf("local ring segment deleted after upload: %v", err)
	}
	if after := ring.Stats(); after.Bytes != before.Bytes || after.Segments != before.Segments {
		t.Fatalf("ring stats changed after upload: before=%+v after=%+v", before, after)
	}

	small := command
	small.MaxBytes = 25
	if _, err := agent.handleCaptureCommand(context.Background(), small); err == nil || !strings.Contains(err.Error(), "exceeds max_bytes") {
		t.Fatalf("oversized ring upload error = %v", err)
	}
	noRing := New(cfg, nil, client, fakeCollector{}, testLogger())
	if _, err := noRing.handleCaptureCommand(context.Background(), command); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("missing ring error = %v", err)
	}
	failed := captureFailureDetail(command, os.ErrNotExist)
	if !strings.HasPrefix(failed, "session=cap_ring ") {
		t.Fatalf("failure detail = %q", failed)
	}
}
