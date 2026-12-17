package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/honeytoken"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

func TestHandleDecoyCommands(t *testing.T) {
	home := t.TempDir()
	content := "# canary_id: canary_cmd_1\n# decoy\nvpn.corp.invalid | user | Decoy-fake\n"
	sum := sha256.Sum256([]byte(content))
	sha := hex.EncodeToString(sum[:])
	a := &Agent{
		cfg:    config.Config{DeviceName: "test-host"},
		client: &transport.Client{AgentID: "agent-cmd-test"},
		log:    slog.Default(),
	}
	a.guardHoneytoken = honeytoken.NewManager(a.client.AgentID, home,
		func(honeytoken.AccessEvent) {}, a.log)
	defer a.guardHoneytoken.Close()

	installCmd := transport.Command{
		Command: "DECOY_INSTALL",
		Decoys: []transport.DecoyFile{{
			CanaryID: "canary_cmd_1",
			Path:     `~/Desktop/passwords.txt`,
			Kind:     "password_file",
			Content:  content,
			SHA256:   sha,
		}},
	}
	detail, err := a.handleDecoyCommand(installCmd)
	if err != nil {
		t.Fatalf("DECOY_INSTALL failed: %v detail=%s", err, detail)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(detail), &parsed); err != nil {
		t.Fatalf("install ack JSON: %v", err)
	}
	if parsed["mechanism"] == nil {
		t.Fatalf("ack has no mechanism: %s", detail)
	}
	installed, _ := parsed["installed"].([]any)
	if len(installed) != 1 {
		t.Fatalf("installed = %v", parsed["installed"])
	}
	path := filepath.Join(home, "Desktop", "passwords.txt")
	if data, err := os.ReadFile(path); err != nil || string(data) != content {
		t.Fatalf("decoy file not written: %v", err)
	}

	invCmd := transport.Command{
		Command: "DECOY_INVENTORY",
		Decoys: []transport.DecoyFile{{
			CanaryID: "canary_cmd_1", Path: `~/Desktop/passwords.txt`, SHA256: sha,
		}},
	}
	detail, err = a.handleDecoyCommand(invCmd)
	if err != nil {
		t.Fatalf("DECOY_INVENTORY failed: %v", err)
	}
	parsed = nil
	if err := json.Unmarshal([]byte(detail), &parsed); err != nil {
		t.Fatalf("inventory ack JSON: %v", err)
	}
	inventory, _ := parsed["inventory"].([]any)
	if len(inventory) != 1 {
		t.Fatalf("inventory = %v", parsed["inventory"])
	}
	first, _ := inventory[0].(map[string]any)
	if first["present"] != true || first["sha256"] != sha {
		t.Fatalf("inventory entry = %v", first)
	}

	// Out-of-band deletion is reported by the next inventory.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	detail, err = a.handleDecoyCommand(invCmd)
	if err != nil {
		t.Fatal(err)
	}
	parsed = nil
	_ = json.Unmarshal([]byte(detail), &parsed)
	inventory, _ = parsed["inventory"].([]any)
	first, _ = inventory[0].(map[string]any)
	if first["present"] != false || first["state"] != "missing" {
		t.Fatalf("inventory after delete = %v", first)
	}

	removeCmd := transport.Command{
		Command: "DECOY_REMOVE",
		Decoys:  []transport.DecoyFile{{CanaryID: "canary_cmd_1", Path: `~/Desktop/passwords.txt`}},
	}
	if detail, err := a.handleDecoyCommand(removeCmd); err != nil {
		t.Fatalf("DECOY_REMOVE missing file should be idempotent: %v %s", err, detail)
	}
}
