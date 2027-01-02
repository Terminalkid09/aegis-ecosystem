package flow

import "encoding/binary"

// parseConntrackFixed parses the two IPv4 TCP ctnetlink layouts emitted
// for every short flow in the R6 workload: the 196-byte update event and
// the 212-byte DESTROY event with accounting counters. Every attribute
// length and type of those exact templates is checked first; any other
// layout falls back to the generic parser, so unknown or extended
// messages keep the full attribute walker.
func parseConntrackFixed(msg []byte, msgType uint16, cache *ipCache) (Record, bool) {
	n := len(msg)
	if n != 196 && n != 212 {
		return Record{}, false
	}
	wantType := uint16(ctSubsystem<<8 | ctMsgNew)
	isDelete := false
	if n == 212 {
		wantType = uint16(ctSubsystem<<8 | ctMsgDelete)
		isDelete = true
	}
	if msgType != wantType || binary.LittleEndian.Uint32(msg[0:4]) != uint32(n) {
		return Record{}, false
	}
	if msg[16] != nfgenAFInet {
		return Record{}, false
	}
	// Original and reply tuple blocks share the same 52-byte layout;
	// their nested tuple attribute types are CTA_TUPLE_ORIG and
	// CTA_TUPLE_REPLY respectively.
	for i, base := range [2]int{20, 72} {
		tupleType := uint16(0x8001)
		if i == 1 {
			tupleType = 0x8002
		}
		if le16(msg, base) != 52 || le16(msg, base+2) != tupleType ||
			le16(msg, base+4) != 20 || le16(msg, base+6) != 0x8001 ||
			le16(msg, base+8) != 8 || le16(msg, base+10) != 1 ||
			le16(msg, base+16) != 8 || le16(msg, base+18) != 2 ||
			le16(msg, base+24) != 28 || le16(msg, base+26) != 0x8002 ||
			le16(msg, base+28) != 5 || le16(msg, base+30) != 1 ||
			le16(msg, base+36) != 6 || le16(msg, base+38) != 2 ||
			le16(msg, base+44) != 6 || le16(msg, base+46) != 3 {
			return Record{}, false
		}
	}
	if msg[52] != 6 || msg[104] != 6 {
		return Record{}, false
	}
	if le16(msg, 124) != 8 || le16(msg, 126) != 12 ||
		le16(msg, 132) != 8 || le16(msg, 134) != 3 {
		return Record{}, false
	}
	var tcpState int
	var origPackets, origBytes, replyPackets, replyBytes uint64
	if !isDelete {
		if le16(msg, 140) != 8 || le16(msg, 142) != 7 ||
			le16(msg, 148) != 48 || le16(msg, 150) != 0x8004 ||
			le16(msg, 152) != 44 || le16(msg, 154) != 0x8001 ||
			le16(msg, 156) != 5 || le16(msg, 158) != 1 {
			return Record{}, false
		}
		tcpState = int(msg[160])
	} else {
		if le16(msg, 140) != 28 || le16(msg, 142) != 0x8009 ||
			le16(msg, 144) != 12 || le16(msg, 146) != 1 ||
			le16(msg, 156) != 12 || le16(msg, 158) != 2 ||
			le16(msg, 168) != 28 || le16(msg, 170) != 0x800a ||
			le16(msg, 172) != 12 || le16(msg, 174) != 1 ||
			le16(msg, 184) != 12 || le16(msg, 186) != 2 ||
			le16(msg, 196) != 16 || le16(msg, 198) != 0x8004 ||
			le16(msg, 200) != 12 || le16(msg, 202) != 0x8001 ||
			le16(msg, 204) != 5 || le16(msg, 206) != 1 {
			return Record{}, false
		}
		tcpState = int(msg[208])
		origPackets = binary.BigEndian.Uint64(msg[148:156])
		origBytes = binary.BigEndian.Uint64(msg[160:168])
		replyPackets = binary.BigEndian.Uint64(msg[176:184])
		replyBytes = binary.BigEndian.Uint64(msg[188:196])
	}
	sport := int(binary.BigEndian.Uint16(msg[60:62]))
	dport := int(binary.BigEndian.Uint16(msg[68:70]))
	if sport <= 0 || dport <= 0 {
		return Record{}, false
	}
	var packets, bytes int64
	if !addConntrackCounter(&packets, origPackets) ||
		!addConntrackCounter(&bytes, origBytes) ||
		!addConntrackCounter(&packets, replyPackets) ||
		!addConntrackCounter(&bytes, replyBytes) {
		return Record{}, false
	}
	rec := Record{
		Proto:     "tcp",
		SrcIP:     cache.dotted4(msg[32:36]),
		DstIP:     cache.dotted4(msg[40:44]),
		SrcPort:   sport,
		DstPort:   dport,
		Bytes:     bytes,
		Packets:   packets,
		Direction: DirUnknown,
		State:     StateNew,
		Sensor:    SensorConntrack,
	}
	status := binary.BigEndian.Uint32(msg[136:140])
	switch tcpState {
	case tcpConntrackEstablished, tcpConntrackFinWait, tcpConntrackCloseWait, tcpConntrackLastAck:
		rec.State = StateEstablished
	case tcpConntrackTimeWait, tcpConntrackClose:
		rec.State = StateClosed
		rec.CloseSeen = true
		rec.closeOnly = true
	case tcpConntrackSynSent, tcpConntrackSynRecv, tcpConntrackSynSent2:
		rec.State = StateNew
		rec.SynSeen = true
	default:
		if status&ipsSeenReply != 0 {
			rec.State = StateEstablished
		}
	}
	if isDelete {
		rec.State = StateClosed
		rec.CloseSeen = true
		rec.closeOnly = true
	}
	rec.validated = true
	return rec, true
}

func le16(b []byte, off int) uint16 {
	return binary.LittleEndian.Uint16(b[off : off+2])
}
