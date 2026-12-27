//go:build windows

package flow

import (
	"context"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// StartSources has no push socket on Windows: the TCP owner table poller is
// the initial/default source. When the agent ETW supervisor is active, the
// agent switches source status to etw and feeds the table from NETWORK_DATA;
// if the helper stops, the agent degrades and resumes this TCP poller.
func StartSources(ctx context.Context, table *Table) (string, bool) {
	return StartSourcesWithOptions(ctx, table, SourceOptions{})
}

// StartSourcesWithOptions keeps the Windows contract explicit: the TCP
// owner table poller is the only active source, with no push fallback.
func StartSourcesWithOptions(ctx context.Context, table *Table, opts SourceOptions) (string, bool) {
	table.SetSensor(SensorProc)
	table.SetSourceStatus("ok", "", "", "unavailable")
	return SensorProc, false
}

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	afInet  = 2
	afInet6 = 23

	tcpTableOwnerPIDAll     = 5
	errorInsufficientBuffer = 122
	errorNotSupported       = 50
	errorInvalidParameter   = 87
)

func fetchTCPFamily(af uintptr) ([]Record, error) {
	var needed uint32
	// First call measures the buffer (ERROR_INSUFFICIENT_BUFFER=122).
	r1, _, _ := procGetExtendedTCPTable.Call(
		0, uintptr(unsafe.Pointer(&needed)), 1, af, tcpTableOwnerPIDAll, 0)
	if r1 != errorInsufficientBuffer && needed == 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable(af=%d) size probe: %d", af, r1)
	}
	if needed == 0 {
		return nil, nil
	}
	buf := make([]byte, needed)
	r1, _, _ = procGetExtendedTCPTable.Call(
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&needed)), 1, af, tcpTableOwnerPIDAll, 0)
	if r1 != 0 {
		if af == afInet6 && (r1 == errorNotSupported || r1 == errorInvalidParameter) {
			return nil, nil
		}
		return nil, fmt.Errorf("GetExtendedTcpTable(af=%d): %d", af, r1)
	}
	if af == afInet6 {
		return ParseTCP6Table(buf[:needed]), nil
	}
	return ParseTCPTable(buf[:needed]), nil
}

// FetchTCPTableRecords returns the current IPv4 and IPv6 TCP owner
// tables as flow records (the Windows local-leg source of R3). Owner
// PIDs are resolved to an executable basename per snapshot; a process
// that exits between table read and lookup stays unknown. These tables
// carry no byte/packet counters. The OS UDP owner table exposes only
// local bound endpoints (no remote address, state or counters), so it
// cannot form a UDP 5-tuple; Windows flows report counters unknown and
// UDP is not claimed.
func FetchTCPTableRecords() ([]Record, error) {
	records, err := fetchTCPFamily(afInet)
	if err != nil {
		return nil, err
	}
	v6, err := fetchTCPFamily(afInet6)
	if err != nil {
		return nil, err
	}
	records = append(records, v6...)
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
