//go:build windows

package telemetry

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// parentPIDs legge PID e parent di tutti i processi con una sola snapshot.
// gopsutil Ppid() apre una snapshot per ogni chiamata (~8 ms su questo host):
// su ~430 processi sono ~3,4 s di CPU alla prima raccolta, ed era il burst che
// si vedeva nel grafico. Una snapshot per tutti costa ~1 ms.
func parentPIDs() map[int32]int32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	out := make(map[int32]int32, 512)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return out
	}
	for {
		out[int32(entry.ProcessID)] = int32(entry.ParentProcessID)
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return out
}
