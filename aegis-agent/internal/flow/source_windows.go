//go:build windows

package flow

import (
	"context"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// StartSources has no push source on Windows in this iteration: the
// ETW feed enriches owner identity (agent wiring) and the TCP owner
// table poller supplies tuples. started=false selects the poller.
func StartSources(ctx context.Context, table *Table) (string, bool) {
	table.SetSensor(SensorProc)
	return SensorProc, false
}

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

// FetchTCPTableRecords returns the current IPv4 TCP owner table as
// flow records (the Windows local-leg source of R3). Owner PIDs are
// resolved to an executable basename for this poll snapshot; a process
// that exits between table read and lookup stays unknown. UDP
// ownership is not in this table; UDP flows on Windows come from the
// ETW feed.
func FetchTCPTableRecords() ([]Record, error) {
	var needed uint32
	// First call measures the buffer (ERROR_INSUFFICIENT_BUFFER=122).
	r1, _, _ := procGetExtendedTCPTable.Call(
		0, uintptr(unsafe.Pointer(&needed)), 1, 2, 5, 0)
	if r1 != 122 && needed == 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable size probe: %d", r1)
	}
	if needed == 0 {
		return nil, nil
	}
	buf := make([]byte, needed)
	r1, _, _ = procGetExtendedTCPTable.Call(
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&needed)), 1, 2, 5, 0)
	if r1 != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable: %d", r1)
	}
	records := ParseTCPTable(buf[:needed])
	names := make(map[int]string)
	for i := range records {
		pid := records[i].OwnerPID
		if pid <= 0 || records[i].OwnerProcess != "" {
			continue
		}
		name, ok := names[pid]
		if !ok {
			name = queryProcessName(pid)
			names[pid] = name
		}
		records[i].OwnerProcess = name
	}
	return records, nil
}

func queryProcessName(pid int) string {
	if pid <= 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 4096)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	if size == 0 {
		return ""
	}
	return filepath.Base(windows.UTF16ToString(buf[:size]))
}
