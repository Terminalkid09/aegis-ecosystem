package kernel

import "testing"

func auditExecLine(arch, syscall string) []string {
	return []string{
		`type=SYSCALL msg=audit(1710000000.123:42): arch=` + arch + ` syscall=` + syscall +
			` success=yes exit=0 a0="/usr/bin/true" pid=4242 ppid=1 uid=1000 auid=1000 exe="/usr/bin/true"`,
		`type=EXECVE msg=audit(1710000000.123:42): argc=1 a0="true"`,
	}
}

func TestParseAuditExecSyscallNumbersByArchitecture(t *testing.T) {
	tests := []struct {
		name    string
		arch    string
		syscall string
		want    bool
	}{
		{"x86_64 execve", "c000003e", "59", true},
		{"x86_64 execveat", "c000003e", "322", true},
		{"x86_64 unrelated syscall", "c000003e", "257", false},
		{"aarch64 execve", "c00000b7", "221", true},
		{"aarch64 execveat", "c00000b7", "281", true},
		{"aarch64 x86_64 number must not match", "c00000b7", "59", false},
		{"i386 execve", "40000003", "11", true},
		{"i386 execveat", "40000003", "358", true},
		{"i386 x86_64 number must not match", "40000003", "59", false},
		{"arm execve", "40000028", "11", true},
		{"arm execveat", "40000028", "387", true},
		{"unknown arch numeric rejected", "c00000ff", "221", false},
		{"textual name accepted", "c00000b7", "execve", true},
		{"textual execveat accepted", "40000003", "execveat", true},
		{"missing arch keeps legacy x86_64", "", "59", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			event, err := ParseAuditRecord(auditExecLine(tc.arch, tc.syscall))
			if err != nil {
				t.Fatalf("ParseAuditRecord: %v", err)
			}
			if tc.want && event == nil {
				t.Fatalf("arch=%s syscall=%s was not accepted as exec", tc.arch, tc.syscall)
			}
			if !tc.want && event != nil {
				t.Fatalf("arch=%s syscall=%s was accepted as exec", tc.arch, tc.syscall)
			}
			if event != nil && (event["comm"] != "true" || event["event_type"] != "PROCESS_CREATED") {
				t.Fatalf("unexpected event: %#v", event)
			}
		})
	}
}
