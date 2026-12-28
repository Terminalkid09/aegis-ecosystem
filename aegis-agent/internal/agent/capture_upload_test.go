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
		cfg config.Config
		id  string
		want string
	}{
		{
			cfg: config.Config{CommandsURL: "https://brain.example/api/v1/telemetry/commands"},
			id:  "cap_abc",
			want: "https://brain.example/api/v1/capture/sessions/cap_abc/upload",
		},
		{
			cfg: config.Config{GuardCommandsURL: "http://127.0.0.1:8000/api/v1/telemetry/commands"},
			id:  "cap_1",
			want: "http://127.0.0.1:8000/api/v1/capture/sessions/cap_1/upload",
		},
		{
			cfg: config.Config{HeartbeatURL: "https://brain.example/api/v1/telemetry/heartbeat"},
			id:  "cap_x",
			want: "https://brain.example/api/v1/capture/sessions/cap_x/upload",
		},
		{
			cfg: config.Config{HeartbeatURL: "http://127.0.0.1:8000/api/v1/heartbeat"},
			id:  "cap_legacy",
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
