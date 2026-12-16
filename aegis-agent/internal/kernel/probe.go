package kernel

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
)

const (
	Full    = "full"
	Partial = "partial"
	Absent  = "absent"

	// C5: the heartbeat's sensor_mode is a closed set. It names the source
	// that is actually running, never the quality of a source that is not.
	SensorEBPF     = "ebpf"
	SensorFallback = "fallback"
	SensorETW      = "etw"
	SensorNone     = "none"

	CAPSysAdmin = 1 << 21
	CAPPerfMon  = 1 << 38
	CAPBPF      = 1 << 39
)

// SensorMode maps the running collectors to the C5 closed set
// ebpf | fallback | etw | none.
//
// A Linux host with neither eBPF nor auditd is still observed by the polling
// collector, so it reports fallback, not none. none means no sensor at all
// (the sensor subsystem is disabled) and is a distinct fleet state, not a
// healthy host with zero events.
func SensorMode(system string, ebpfOn, auditdOn, etwOn bool) string {
	if ebpfOn {
		return SensorEBPF
	}
	if etwOn {
		return SensorETW
	}
	if auditdOn {
		return SensorFallback
	}
	switch strings.ToLower(strings.TrimSpace(system)) {
	case "linux", "windows":
		return SensorFallback
	default:
		return SensorNone
	}
}

// ReconcileETWMode corrects a sampled sensor mode with the ETW supervisor's
// live state. The supervisor starts the helper asynchronously, so a snapshot
// taken immediately after Start may not see it; the reverse happens when the
// helper dies or is restarted. A heartbeat that repeats the bootstrap sample
// would keep saying fallback on a healthy ETW host (or etw on a dead one),
// which is the silent lie C5 exists to prevent. Liveness at send time wins.
func ReconcileETWMode(sampled string, etwRunning bool) string {
	if etwRunning {
		return SensorETW
	}
	if sampled == SensorETW {
		return SensorFallback
	}
	return sampled
}

func ParseKernelRelease(release string) []int {
	release = strings.TrimSpace(release)
	if release == "" {
		return nil
	}
	parts := strings.SplitN(release, "-", 2)[0]
	fields := strings.Split(parts, ".")
	out := make([]int, 0, 3)
	for _, field := range fields {
		if field == "" {
			break
		}
		value, err := strconv.Atoi(field)
		if err != nil {
			break
		}
		out = append(out, value)
	}
	return out
}

func KernelSupportsEBPF(release string) bool {
	version := ParseKernelRelease(release)
	return len(version) >= 2 && (version[0] > 5 || (version[0] == 5 && version[1] >= 8))
}

func ParseCapEff(status string) int64 {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return -1
		}
		value, err := strconv.ParseInt(fields[1], 16, 64)
		if err != nil {
			return -1
		}
		return value
	}
	return -1
}

func HasEBPFCaps(mask int64) bool {
	if mask < 0 {
		return false
	}
	if mask&CAPSysAdmin != 0 {
		return true
	}
	return mask&CAPBPF != 0 && mask&CAPPerfMon != 0
}

// Probe returns a unified agent-shaped kernel profile and never panics.
func Probe() map[string]any {
	if runtime.GOOS != "linux" {
		return map[string]any{"profile": Absent, "reason": "not-linux", "kernel": runtime.GOOS}
	}
	releaseBytes, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	release := strings.TrimSpace(string(releaseBytes))
	if release == "" {
		release = "unknown"
	}
	kernelOK := KernelSupportsEBPF(release)
	_, btfErr := os.Stat("/sys/kernel/btf/vmlinux")
	btfOK := btfErr == nil
	status, _ := os.ReadFile("/proc/self/status")
	capEff := ParseCapEff(string(status))
	capsOK := HasEBPFCaps(capEff)
	if kernelOK && btfOK && capsOK {
		return map[string]any{"profile": Full, "reason": "", "kernel": release, "btf": true, "caps": true}
	}
	var reasons []string
	if !kernelOK {
		reasons = append(reasons, fmt.Sprintf("kernel-%s-too-old", release))
	}
	if !btfOK {
		reasons = append(reasons, "no-btf")
	}
	if !capsOK {
		reasons = append(reasons, "no-caps")
	}
	profile := Absent
	if kernelOK && (btfOK || capsOK) {
		profile = Partial
	}
	return map[string]any{"profile": profile, "reason": strings.Join(reasons, "+"), "kernel": release, "btf": btfOK, "caps": capsOK}
}

func AuditdAvailable() string {
	for _, path := range []string{"/var/log/audit/audit.log"} {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}

func SystemdAvailable() bool {
	info, err := os.Stat("/run/systemd/system")
	return err == nil && info.IsDir()
}
