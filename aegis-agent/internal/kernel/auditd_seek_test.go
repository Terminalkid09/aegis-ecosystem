package kernel

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditdTailerSeekEndSkipsExistingHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	oldRecord := `type=SYSCALL msg=audit(1700000000.100:10): arch=c000003e syscall=59 success=yes exit=0 a0="/bin/old" pid=101 ppid=1 uid=0 auid=0 exe="/bin/old"` + "\n" +
		`type=EXECVE msg=audit(1700000000.100:10): argc=1 a0="old"` + "\n"
	if err := os.WriteFile(path, []byte(oldRecord), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := NewAuditdTailer(path)
	if err := tailer.SeekEnd(); err != nil {
		t.Fatal(err)
	}
	if events := tailer.Poll(); len(events) != 0 {
		t.Fatalf("SeekEnd replayed old history: %#v", events)
	}
	newRecord := `type=SYSCALL msg=audit(1700000001.200:11): arch=c000003e syscall=59 success=yes exit=0 a0="/bin/new" pid=202 ppid=1 uid=0 auid=0 exe="/bin/new"` + "\n" +
		`type=EXECVE msg=audit(1700000001.200:11): argc=1 a0="new"` + "\n"
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(newRecord); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	events := tailer.Poll()
	if len(events) != 1 || events[0]["comm"] != "new" {
		t.Fatalf("post-SeekEnd event = %#v, want only the new exec", events)
	}
}
