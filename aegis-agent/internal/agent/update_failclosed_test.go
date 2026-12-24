package agent

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

func TestUpdateAgentFailsClosedWithoutStaging(t *testing.T) {
	home := t.TempDir()
	a := &Agent{
		cfg: config.Config{AgentHome: home, Version: "5.0.0", ServerURL: "https://brain.example"},
		log: slog.Default(),
	}
	err := a.handleUpdate(context.Background(), transport.Command{
		Command:     "UPDATE_AGENT",
		URL:         "https://brain.example/api/v1/deploy/artifacts/aegis-agent.exe",
		SHA256:      strings.Repeat("a", 64),
		Manifest:    `{"artifacts":[]}`,
		ManifestSig: strings.Repeat("b", 128),
		Version:     "5.0.1",
	})
	if err == nil || !strings.Contains(err.Error(), "remote update is disabled") {
		t.Fatalf("handleUpdate error = %v, want explicit fail-closed error", err)
	}
	entries, readErr := os.ReadDir(home)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, entry := range entries {
		if entry.Name() == "update.pending" || entry.Name() == "update.state" {
			t.Fatalf("unexpected update artifact after refusal: %s", entry.Name())
		}
	}
}
