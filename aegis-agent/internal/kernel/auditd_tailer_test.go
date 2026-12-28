package kernel

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestAuditdTailerInterleaved(t *testing.T) {
	execA := []string{
		`type=SYSCALL msg=audit(1700000000.123:456): syscall=59 success=yes pid=101 ppid=100 uid=1000 exe="/bin/bash"`,
		`type=EXECVE msg=audit(1700000000.123:456): argc=1 a0="bash"`,
	}
	execB := []string{
		`type=SYSCALL msg=audit(1700000000.124:457): syscall=59 success=yes pid=103 ppid=100 uid=0 exe="/usr/bin/evil"`,
		`type=EXECVE msg=audit(1700000000.124:457): argc=1 a0="evil"`,
	}
	blob := strings.Join([]string{execA[0], execB[0], execA[1], execB[1]}, "\n") + "\n"
	file, err := os.CreateTemp(t.TempDir(), "audit-*.log")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(blob); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	events := NewAuditdTailer(file.Name()).Poll()
	if len(events) != 2 {
		t.Fatalf("eventi = %d: %#v", len(events), events)
	}
	comms := []string{events[0]["comm"].(string), events[1]["comm"].(string)}
	sort.Strings(comms)
	if comms[0] != "bash" || comms[1] != "evil" {
		t.Fatalf("comms = %v", comms)
	}
}

func TestAuditdTailerWaitsForCompleteRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	part := `type=SYSCALL msg=audit(1700000000.123:456): syscall=59 success=yes pid=101 ppid=100 uid=1000 exe="/bin/bash"`
	rest := "\n" + `type=EXECVE msg=audit(1700000000.123:456): argc=1 a0="bash"` + "\n"
	if err := os.WriteFile(path, []byte(part), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := NewAuditdTailer(path)
	if events := tailer.Poll(); len(events) != 0 {
		t.Fatalf("partial line produced %d events: %#v", len(events), events)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(rest); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	events := tailer.Poll()
	if len(events) != 1 || events[0]["comm"] != "bash" {
		t.Fatalf("completed record = %#v, want one bash exec", events)
	}
}

func TestAuditdTailerConsumesCompletePrefixAndBuffersTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	first := `type=SYSCALL msg=audit(1700000000.123:456): syscall=59 success=yes pid=101 ppid=100 uid=1000 exe="/bin/bash"` + "\n" +
		`type=EXECVE msg=audit(1700000000.123:456): argc=1 a0="bash"` + "\n"
	tail := `type=SYSCALL msg=audit(1700000000.124:457): syscall=59 success=yes pid=103 ppid=100 uid=0 exe="/usr/bin/evil"`
	if err := os.WriteFile(path, []byte(first+tail), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := NewAuditdTailer(path)
	events := tailer.Poll()
	if len(events) != 1 || events[0]["comm"] != "bash" {
		t.Fatalf("prefix poll = %#v, want one bash exec", events)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("\n" + `type=EXECVE msg=audit(1700000000.124:457): argc=1 a0="evil"` + "\n"); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	events = tailer.Poll()
	if len(events) != 1 || events[0]["comm"] != "evil" {
		t.Fatalf("tail poll = %#v, want one evil exec", events)
	}
}

func TestAuditdTailerReloadsAfterRotationWithLargerFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	recA := `type=SYSCALL msg=audit(1700000000.123:456): syscall=59 success=yes pid=101 ppid=100 uid=1000 exe="/bin/a"` + "\n" +
		`type=EXECVE msg=audit(1700000000.123:456): argc=1 a0="a"` + "\n"
	if err := os.WriteFile(path, []byte(recA), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := NewAuditdTailer(path)
	if events := tailer.Poll(); len(events) != 1 {
		t.Fatalf("initial poll = %#v, want one event", events)
	}
	recB := `type=SYSCALL msg=audit(1700000001.000:999): syscall=59 success=yes pid=202 ppid=100 uid=0 exe="/usr/bin/very-long-replacement-binary-name"` + "\n" +
		`type=EXECVE msg=audit(1700000001.000:999): argc=1 a0="very-long-replacement-binary-name"` + "\n"
	if len(recB) <= len(recA) {
		t.Fatal("test fixture: replacement record must be larger than the old offset")
	}
	rotated := filepath.Join(dir, "audit.log.new")
	if err := os.WriteFile(rotated, []byte(recB), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(rotated, path); err != nil {
		t.Fatal(err)
	}
	events := tailer.Poll()
	if len(events) != 1 || events[0]["comm"] != "very-long-replacement-binary-name" {
		t.Fatalf("rotated poll = %#v, want the new file's record", events)
	}
}

func TestParseAuditRecordDegradesWhenExeIsMissing(t *testing.T) {
	event, err := ParseAuditRecord([]string{
		`type=SYSCALL msg=audit(1700000000.123:456): syscall=59 success=yes pid=101 ppid=100 uid=1000`,
		`type=EXECVE msg=audit(1700000000.123:456): argc=1 a0="bash"`,
	})
	if err != nil || event == nil {
		t.Fatalf("event=%v err=%v", event, err)
	}
	if event["quality"] != "degraded:missing-exe" {
		t.Fatalf("quality = %v, want degraded:missing-exe", event["quality"])
	}
	if event["comm"] != "bash" {
		t.Fatalf("comm = %v, want bash from EXECVE a0", event["comm"])
	}
}
