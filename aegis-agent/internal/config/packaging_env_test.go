package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLinuxEnvExampleUsesActiveVariableNames guards the shipped example against
// the legacy NODETRACE_* names that the 5.0 config loader no longer reads.
func TestLinuxEnvExampleUsesActiveVariableNames(t *testing.T) {
	path := filepath.Join("..", "..", "packaging", "linux", "etc", "aegis-agent", "aegis-agent.env.example")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, legacy := range []string{"NODETRACE_EBPF", "NODETRACE_EBPF_COLLECTOR", "NODETRACE_EBPF_OBJ", "NODETRACE_AUDITD", "NODETRACE_AUDIT_LOG"} {
		if strings.Contains(text, legacy+"=") {
			t.Fatalf("env example still uses legacy variable %s", legacy)
		}
	}
	for _, active := range []string{"AEGIS_EBPF=true", "AEGIS_EBPF_COLLECTOR=", "AEGIS_EBPF_OBJ=", "AEGIS_AUDITD=true", "AEGIS_AUDIT_LOG="} {
		if !strings.Contains(text, active) {
			t.Fatalf("env example is missing active variable %s", active)
		}
	}
}
