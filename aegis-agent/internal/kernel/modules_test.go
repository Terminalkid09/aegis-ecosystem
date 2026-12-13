package kernel

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadModuleSnapshotParsesProcModules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "modules")
	content := "Module                  Size  Used by\n" +
		"binfmt_misc            16384  1\n" +
		"nf_tables             303104  4\n" +
		"overlay               151552  1\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	modules, err := ReadModuleSnapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(modules) != 3 || modules[0] != "binfmt_misc" || modules[2] != "overlay" {
		t.Fatalf("modules = %v", modules)
	}
}

func TestReadModuleSnapshotReportsAMissingFile(t *testing.T) {
	if _, err := ReadModuleSnapshot(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a missing module list must be reported, not treated as empty")
	}
}

func TestDiffModulesReportsAddsAndRemoves(t *testing.T) {
	changes := DiffModules(
		[]string{"binfmt_misc", "nf_tables", "overlay"},
		[]string{"binfmt_misc", "overlay", "tun"},
	)
	if len(changes) != 2 {
		t.Fatalf("changes = %+v", changes)
	}
	if changes[0].Name != "nf_tables" || changes[0].Action != ModuleRemoved {
		t.Fatalf("first change = %+v, want nf_tables removed", changes[0])
	}
	if changes[1].Name != "tun" || changes[1].Action != ModuleAdded {
		t.Fatalf("second change = %+v, want tun added", changes[1])
	}
}

func TestDiffModulesIsStableAndSilentWithoutChanges(t *testing.T) {
	same := []string{"binfmt_misc", "overlay"}
	if changes := DiffModules(same, same); len(changes) != 0 {
		t.Fatalf("changes = %+v, want none", changes)
	}
	if changes := DiffModules(nil, nil); len(changes) != 0 {
		t.Fatalf("changes = %+v, want none", changes)
	}
}
