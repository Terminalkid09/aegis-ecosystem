package kernel

import (
	"encoding/json"
	"testing"
)

// TestEBPFAndAuditParityForTheSameExec is the S3 parity test.
//
// S3 requires that the eBPF collector and the fallback collector produce the
// same event for the same observable action — "a parity test, not an argument".
// The two sources see the same exec of /usr/bin/curl by pid 4242 (parent 1,
// uid 1000) and must agree on every field a consumer reads: event type, pid,
// ppid, uid, comm and the executable path.
//
// The transports differ by construction (eBPF emits one JSON line from the
// kernel; auditd emits a multi-record SYSCALL+EXECVE group), and that is the
// only difference this test allows. Anything else that diverges is a bug in one
// of the two parsers, because the Brain cannot tell which collector produced a
// row and must not have to.
func TestEBPFAndAuditParityForTheSameExec(t *testing.T) {
	// eBPF: the shape aegis-collector prints for one exec.
	ebpfLine := `{"schema_version":2,"event_type":"PROCESS_CREATED",` +
		`"pid":4242,"ppid":1,"uid":1000,"comm":"curl",` +
		`"filename":"/usr/bin/curl","ts_ns":1710000000123456789,"boot_id":"boot-a"}`

	ebpfEvent, err := ParseLine(ebpfLine)
	if err != nil {
		t.Fatalf("eBPF parse: %v", err)
	}

	// auditd: the same exec as the kernel audit subsystem records it.
	auditLines := []string{
		`type=SYSCALL msg=audit(1710000000.123:42): arch=c000003e syscall=59 success=yes exit=0 ` +
			`a0="/usr/bin/curl" pid=4242 ppid=1 uid=1000 auid=1000 exe="/usr/bin/curl"`,
		`type=EXECVE msg=audit(1710000000.123:42): argc=1 a0="curl"`,
	}
	auditEvent, err := ParseAuditRecord(auditLines)
	if err != nil {
		t.Fatalf("auditd parse: %v", err)
	}
	if auditEvent == nil {
		t.Fatal("auditd produced no event for a successful exec")
	}

	// The fields a consumer reads must be identical. Numbers arrive as float64
	// from the eBPF JSON line and as int from the auditd parser, so they are
	// compared numerically rather than by Go type: the Brain reads them as JSON
	// numbers either way, and a type difference here is not a parity break.
	for _, field := range []string{"event_type", "comm", "filename"} {
		if ebpfEvent[field] != auditEvent[field] {
			t.Errorf("parity broken on %q: eBPF=%v auditd=%v", field, ebpfEvent[field], auditEvent[field])
		}
	}
	for _, field := range []string{"pid", "ppid", "uid"} {
		if asInt(ebpfEvent[field]) != asInt(auditEvent[field]) {
			t.Errorf("parity broken on %q: eBPF=%v auditd=%v", field, ebpfEvent[field], auditEvent[field])
		}
	}

	// Both must produce a process-creation event, not something else.
	if ebpfEvent["event_type"] != "PROCESS_CREATED" || auditEvent["event_type"] != "PROCESS_CREATED" {
		t.Fatalf("event_type: eBPF=%v auditd=%v, want PROCESS_CREATED on both",
			ebpfEvent["event_type"], auditEvent["event_type"])
	}

	// A consumer must be able to identify the same process from either row.
	if asInt(ebpfEvent["pid"]) != 4242 || asInt(auditEvent["pid"]) != 4242 {
		t.Fatalf("pid: eBPF=%v auditd=%v, want 4242", ebpfEvent["pid"], auditEvent["pid"])
	}
}

// asInt normalises the numeric shapes the two parsers produce (float64 from a
// decoded JSON line, int from the auditd map) so parity is compared by value.
func asInt(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case float64:
		return int64(n)
	case json.Number:
		parsed, err := n.Int64()
		if err != nil {
			return -1
		}
		return parsed
	case string:
		var out int64
		for _, r := range n {
			if r < '0' || r > '9' {
				return -1
			}
			out = out*10 + int64(r-'0')
		}
		return out
	default:
		return -1
	}
}

// TestEBPFAndAuditAgreeOnRejection is the other half of parity: the two
// collectors must also agree on what is *not* an event. A failed exec is not a
// process creation, and neither collector may invent one.
func TestEBPFAndAuditAgreeOnRejection(t *testing.T) {
	// auditd: success=no is a failed exec, not a creation.
	failed := []string{
		`type=SYSCALL msg=audit(1710000000.200:43): arch=c000003e syscall=59 success=no exit=-2 ` +
			`a0="/usr/bin/missing" pid=4243 ppid=1 uid=1000 auid=1000 exe="/usr/bin/missing"`,
	}
	if ev, err := ParseAuditRecord(failed); err != nil || ev != nil {
		t.Fatalf("auditd: failed exec produced %v (err=%v), want nil", ev, err)
	}

	// auditd: a non-exec syscall (open=2) is not a process creation.
	nonExec := []string{
		`type=SYSCALL msg=audit(1710000000.300:44): arch=c000003e syscall=2 success=yes exit=3 ` +
			`a0="/etc/passwd" pid=4244 ppid=1 uid=1000 auid=1000 exe="/usr/bin/cat"`,
	}
	if ev, err := ParseAuditRecord(nonExec); err != nil || ev != nil {
		t.Fatalf("auditd: non-exec syscall produced %v (err=%v), want nil", ev, err)
	}

	// eBPF: pid 0 is not a real process, and an unknown type is not an event.
	if _, err := ParseLine(`{"event_type":"PROCESS_CREATED","pid":0}`); err == nil {
		t.Fatal("eBPF accepted pid 0")
	}
	if _, err := ParseLine(`{"event_type":"NOT_A_TYPE","pid":1}`); err == nil {
		t.Fatal("eBPF accepted an unknown event_type")
	}
}

// TestSensorModeNeverReportsAPollingHostAsHealthy is the S3 rule that a silent
// collector must not look like a working one. Polling is a declared fallback,
// never "full" and never "partial".
func TestSensorModeNeverReportsAPollingHostAsHealthy(t *testing.T) {
	if got := SensorMode("linux", false, false, false); got != SensorFallback {
		t.Fatalf("no eBPF and no auditd: got %q, want fallback", got)
	}
	if got := SensorMode("linux", true, false, false); got != SensorEBPF {
		t.Fatalf("eBPF active: got %q, want %q", got, SensorEBPF)
	}
	if got := SensorMode("linux", false, true, false); got != SensorFallback {
		t.Fatalf("auditd only: got %q, want %q", got, SensorFallback)
	}
	if got := SensorMode("windows", false, false, true); got != SensorETW {
		t.Fatalf("etw: got %q, want %q", got, SensorETW)
	}
	// A non-Linux, non-Windows host has no kernel collector at all; it must
	// say so instead of pretending polling is a kernel sensor.
	if got := SensorMode("darwin", false, false, false); got != SensorNone {
		t.Fatalf("darwin: got %q, want %q", got, SensorNone)
	}
	// The four values are a closed set: nothing else may escape.
	allowed := map[string]bool{
		SensorEBPF: true, SensorFallback: true, SensorETW: true, SensorNone: true,
	}
	for _, system := range []string{"linux", "windows", "darwin", ""} {
		for _, ebpfOn := range []bool{false, true} {
			for _, auditdOn := range []bool{false, true} {
				for _, etwOn := range []bool{false, true} {
					mode := SensorMode(system, ebpfOn, auditdOn, etwOn)
					if !allowed[mode] {
						t.Fatalf("SensorMode(%q,%v,%v,%v) = %q, outside the C5 set",
							system, ebpfOn, auditdOn, etwOn, mode)
					}
				}
			}
		}
	}
}
