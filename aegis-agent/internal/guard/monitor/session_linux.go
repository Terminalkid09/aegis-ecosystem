//go:build linux

package monitor

import (
	"fmt"
	"os"
	"strings"
)

// sessionID reads the POSIX session id of a process. A process that already
// exited, or a kernel without /proc/<pid>/sessionid, yields "unknown" rather
// than an empty field.
func sessionID(pid int32) string {
	if pid <= 0 {
		return "unknown"
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/sessionid", pid))
	if err != nil {
		return "unknown"
	}
	return parseSessionID(data)
}

func parseSessionID(data []byte) string {
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "unknown"
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return "unknown"
		}
	}
	return value
}
