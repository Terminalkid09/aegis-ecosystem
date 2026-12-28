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

func TestUpdateAgentRejectsMissingManifestKeyWithoutStaging(t *testing.T) {
	home := t.TempDir()
	a := &Agent{
		cfg: config.Config{AgentHome: home, Version: "5.0.0", ServerURL: "https://brain.example"},
		log: slog.Default(),
	}
	err := a.handleUpdate(context.Background(), transport.Command{
		Command:     "UPDATE_AGENT",
		DeliveryID:  "d1",
		URL:         "https://brain.example/api/v1/deploy/artifacts/unified-5.0.1.tar.gz",
		SHA256:      strings.Repeat("a", 64),
		Manifest:    `{"artifacts":[]}`,
		ManifestSig: strings.Repeat("b", 128),
		Version:     "5.0.1",
	})
	if err == nil || !strings.Contains(err.Error(), "manifest public key not configured") {
		t.Fatalf("handleUpdate error = %v, want missing manifest key refusal", err)
	}
	entries, readErr := os.ReadDir(home)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("unexpected files after refusal: %v", entries)
	}
}

func TestUpdateAgentRejectsInvalidManifest(t *testing.T) {
	home := t.TempDir()
	a := &Agent{
		cfg: config.Config{
			AgentHome:      home,
			Version:        "5.0.0",
			ServerURL:      "https://brain.example",
			ManifestPubKey: "l2EBppcwnLG+lH4IW/2QB0iC3mxiMHmpWP+ty2nGWCg=",
		},
		log: slog.Default(),
	}
	err := a.handleUpdate(context.Background(), transport.Command{
		Command:     "UPDATE_AGENT",
		DeliveryID:  "d1",
		URL:         "https://brain.example/api/v1/deploy/artifacts/unified-5.0.1.tar.gz",
		SHA256:      strings.Repeat("a", 64),
		Manifest:    `{"artifacts":[]}`,
		ManifestSig: strings.Repeat("b", 128),
		Version:     "5.0.1",
	})
	if err == nil || !strings.Contains(err.Error(), "invalid Ed25519 manifest") {
		t.Fatalf("handleUpdate error = %v, want invalid manifest refusal", err)
	}
	if _, statErr := os.Stat(home); statErr != nil {
		t.Fatal(statErr)
	}
}
