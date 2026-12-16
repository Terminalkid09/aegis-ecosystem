package flow

import "encoding/binary"

// ParseTCPTable parses a GetExtendedTcpTable (AF_INET,
// TCP_TABLE_OWNER_PID_ALL) buffer: a u32 entry count followed by
// 24-byte MIB_TCPROW_OWNER_PID rows. Ports sit in the network-order
// high half of their DWORDs. Listener rows are sockets, not flows,
// and are skipped. Pure function so the layout is testable on any OS;
// the live fetch is in source_windows.go.
func ParseTCPTable(buf []byte) []Record {
	if len(buf) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	var out []Record
	for i := 0; i < count; i++ {
		off := 4 + i*24
		if off+24 > len(buf) {
			break
		}
		row := buf[off : off+24]
		state := binary.LittleEndian.Uint32(row[0:4])
		if state == 2 { // LISTEN
			continue
		}
		rec := Record{
			SrcIP:    dotted4(row[4:8]),
			SrcPort:  int(binary.BigEndian.Uint16(row[8:10])),
			DstIP:    dotted4(row[12:16]),
			DstPort:  int(binary.BigEndian.Uint16(row[16:18])),
			Proto:    "tcp",
			Sensor:   SensorProc,
			OwnerPID: int(binary.LittleEndian.Uint32(row[20:24])),
		}
		switch state {
		case 5: // ESTABLISHED
			rec.State = StateEstablished
			rec.Direction = DirOutbound
		case 11, 1: // TIME_WAIT, CLOSED
			rec.State = StateClosed
		default:
			rec.State = StateNew
		}
		if rec.Valid() {
			out = append(out, rec)
		}
	}
	return out
}
