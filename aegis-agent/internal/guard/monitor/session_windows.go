//go:build windows

package monitor

import (
	"strconv"
	"syscall"
	"unsafe"
)

var processIDToSessionID = syscall.NewLazyDLL("kernel32.dll").NewProc("ProcessIdToSessionId")

// sessionID returns the Windows session id for a process. A protected process
// or a PID that already exited yields "unknown".
func sessionID(pid int32) string {
	if pid <= 0 {
		return "unknown"
	}
	var id uint32
	ok, _, _ := processIDToSessionID.Call(uintptr(pid), uintptr(unsafe.Pointer(&id)))
	if ok == 0 {
		return "unknown"
	}
	return strconv.FormatUint(uint64(id), 10)
}
