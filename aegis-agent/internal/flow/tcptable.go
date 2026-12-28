package flow

import (
	"encoding/binary"
	"net"
)

// ParseTCPTable parses a GetExtendedTcpTable (AF_INET,
// TCP_TABLE_OWNER_PID_ALL) buffer: a u32 entry count followed by
// 24-byte MIB_TCPROW_OWNER_PID rows. Ports sit in the network-order
// high half of their DWORDs.
//
// LISTEN rows are sockets, not flows, and TIME_WAIT/CLOSED/DELETE_TCB
// rows are dead entries with no useful owner or counters; all are
// skipped instead of emitted as zero-counter closed flows. A row whose
// local port has a listener is the accepted inbound leg and is
// oriented remote -> local; other rows are outbound local -> remote.
// The owner table has no byte/packet counters, so they stay zero and
// are omitted on the wire (unknown, not observed zero). Pure function
// so the layout is testable on any OS; the live fetch is in
// source_windows.go.
func ParseTCPTable(buf []byte) []Record {
	if len(buf) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	if maxRows := uint64((len(buf) - 4) / 24); uint64(count) > maxRows {
		// Never trust the entry count for capacity: a truncated or
		// malformed buffer must not trigger a huge allocation. Compare
		// as uint64 before int conversion so a 32-bit target cannot see
		// a negative count.
		count = uint32(maxRows)
	}
	type row struct {
		state      uint32
		localIP    string
		localPort  int
		remoteIP   string
		remotePort int
		ownerPID   int
	}
	listenPorts := make(map[listenerKey]bool)
	rows := make([]row, 0, int(count))
	for i := 0; i < int(count); i++ {
		off := 4 + i*24
		if off+24 > len(buf) {
			break
		}
		raw := buf[off : off+24]
		state := binary.LittleEndian.Uint32(raw[0:4])
		localIP := dotted4(raw[4:8])
		localPort := int(binary.BigEndian.Uint16(raw[8:10]))
		remoteIP := dotted4(raw[12:16])
		remotePort := int(binary.BigEndian.Uint16(raw[16:18]))
		ownerPID := boundedPID(binary.LittleEndian.Uint32(raw[20:24]))
		if state == 2 { // LISTEN
			if localPort > 0 {
				listenPorts[listenerKey{ip: localIP, port: localPort}] = true
			}
			continue
		}
		rows = append(rows, row{
			state: state, localIP: localIP, localPort: localPort,
			remoteIP: remoteIP, remotePort: remotePort, ownerPID: ownerPID,
		})
	}
	var out []Record
	for _, r := range rows {
		switch r.state {
		case 1, 2, 11, 12: // CLOSED, LISTEN, TIME_WAIT, DELETE_TCB
			continue
		}
		if r.localPort == 0 || r.remotePort == 0 || r.remoteIP == "0.0.0.0" {
			continue
		}
		rec := Record{
			Proto:    "tcp",
			Sensor:   SensorProc,
			OwnerPID: r.ownerPID,
		}
		bothLoopback := isLoopbackIP(r.localIP) && isLoopbackIP(r.remoteIP)
		if isListenerFor(listenPorts, r.localIP, r.localPort) {
			rec.SrcIP, rec.SrcPort = r.remoteIP, r.remotePort
			rec.DstIP, rec.DstPort = r.localIP, r.localPort
			rec.Direction = DirInbound
		} else {
			rec.SrcIP, rec.SrcPort = r.localIP, r.localPort
			rec.DstIP, rec.DstPort = r.remoteIP, r.remotePort
			rec.Direction = DirOutbound
		}
		if bothLoopback {
			rec.Direction = DirUnknown
		}
		switch r.state {
		case 3, 4: // SYN_SENT, SYN_RCVD
			rec.State = StateNew
		case 5, 6, 7, 8, 9, 10: // ESTABLISHED and actively closing states
			rec.State = StateEstablished
		default:
			continue // unknown state: never invent an established flow
		}
		if rec.Valid() {
			out = append(out, rec)
		}
	}
	return out
}

// maxPlatformInt bounds signal-safe PID conversion on 32-bit targets.
var maxPlatformInt = uint64(^uint(0) >> 1)

func boundedPID(v uint32) int {
	if uint64(v) > maxPlatformInt {
		return 0 // unknown owner, never a negative PID
	}
	return int(v)
}

// ParseTCP6Table parses a GetExtendedTcpTable buffer for AF_INET6,
// TCP_TABLE_OWNER_PID_ALL: a u32 entry count followed by 56-byte
// MIB_TCP6ROW_OWNER_PID rows. Addresses are 16 bytes, local/remote
// ports are network-order u16 in the first two bytes of their DWORD
// fields, state and owning PID follow at offsets 48 and 52.
func ParseTCP6Table(buf []byte) []Record {
	if len(buf) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	if maxRows := uint64((len(buf) - 4) / 56); uint64(count) > maxRows {
		// Never trust the entry count for capacity: a truncated or
		// malformed buffer must not trigger a huge allocation.
		count = uint32(maxRows)
	}
	type row struct {
		state      uint32
		localIP    string
		localPort  int
		remoteIP   string
		remotePort int
		ownerPID   int
	}
	listenPorts := make(map[listenerKey]bool)
	rows := make([]row, 0, int(count))
	for i := 0; i < int(count); i++ {
		off := 4 + i*56
		if off+56 > len(buf) {
			break
		}
		raw := buf[off : off+56]
		state := binary.LittleEndian.Uint32(raw[48:52])
		localIP := net.IP(raw[0:16]).String()
		localPort := int(binary.BigEndian.Uint16(raw[20:22]))
		remoteIP := net.IP(raw[24:40]).String()
		remotePort := int(binary.BigEndian.Uint16(raw[44:46]))
		ownerPID := boundedPID(binary.LittleEndian.Uint32(raw[52:56]))
		if state == 2 { // LISTEN
			if localPort > 0 {
				listenPorts[listenerKey{ip: localIP, port: localPort}] = true
			}
			continue
		}
		rows = append(rows, row{
			state: state, localIP: localIP, localPort: localPort,
			remoteIP: remoteIP, remotePort: remotePort, ownerPID: ownerPID,
		})
	}
	var out []Record
	for _, r := range rows {
		switch r.state {
		case 1, 2, 11, 12: // CLOSED, LISTEN, TIME_WAIT, DELETE_TCB
			continue
		}
		if r.localPort == 0 || r.remotePort == 0 || r.remoteIP == "::" {
			continue
		}
		rec := Record{
			Proto:    "tcp",
			Sensor:   SensorProc,
			OwnerPID: r.ownerPID,
		}
		bothLoopback := isLoopbackIP(r.localIP) && isLoopbackIP(r.remoteIP)
		if isListenerFor(listenPorts, r.localIP, r.localPort) {
			rec.SrcIP, rec.SrcPort = r.remoteIP, r.remotePort
			rec.DstIP, rec.DstPort = r.localIP, r.localPort
			rec.Direction = DirInbound
		} else {
			rec.SrcIP, rec.SrcPort = r.localIP, r.localPort
			rec.DstIP, rec.DstPort = r.remoteIP, r.remotePort
			rec.Direction = DirOutbound
		}
		if bothLoopback {
			rec.Direction = DirUnknown
		}
		switch r.state {
		case 3, 4: // SYN_SENT, SYN_RCVD
			rec.State = StateNew
		case 5, 6, 7, 8, 9, 10: // ESTABLISHED and actively closing states
			rec.State = StateEstablished
		default:
			continue // unknown state: never invent an established flow
		}
		if rec.Valid() {
			out = append(out, rec)
		}
	}
	return out
}
