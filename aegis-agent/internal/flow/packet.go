package flow

import (
	"encoding/binary"
	"fmt"
)

// TCP flag bits (offset 13 of a TCP header).
const (
	FlagFIN = 0x01
	FlagSYN = 0x02
	FlagRST = 0x04
	FlagACK = 0x10
)

// ParseFrame parses an Ethernet/IPv4 frame header into a flow Record
// plus transport flags. It reads addresses, ports, protocol and the
// IP length only; the bytes after the transport header are never
// inspected beyond counting them in the IP length. IPv6 frames are
// reported not-ok (documented limitation of the AF_PACKET source).
func ParseFrame(frame []byte) (Record, uint8, bool) {
	const ethHeader = 14
	if len(frame) < ethHeader {
		return Record{}, 0, false
	}
	etherType := binary.BigEndian.Uint16(frame[12:14])
	off := ethHeader
	if etherType == 0x8100 { // VLAN tag
		if len(frame) < ethHeader+4 {
			return Record{}, 0, false
		}
		etherType = binary.BigEndian.Uint16(frame[16:18])
		off = ethHeader + 4
	}
	if etherType != 0x0800 || len(frame) < off+20 {
		return Record{}, 0, false
	}
	ip := frame[off:]
	version := ip[0] >> 4
	ihl := int(ip[0]&0x0F) * 4
	if version != 4 || ihl < 20 || len(ip) < ihl {
		return Record{}, 0, false
	}
	totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
	if totalLen < ihl || totalLen > len(ip) {
		totalLen = len(ip)
	}
	protoNum := ip[9]
	srcIP := fmt.Sprintf("%d.%d.%d.%d", ip[12], ip[13], ip[14], ip[15])
	dstIP := fmt.Sprintf("%d.%d.%d.%d", ip[16], ip[17], ip[18], ip[19])
	body := ip[ihl:totalLen]

	rec := Record{
		SrcIP: srcIP, DstIP: dstIP,
		Bytes: int64(totalLen), Packets: 1,
		Direction: DirUnknown, Sensor: SensorAFPacket, Incremental: true,
	}
	var flags uint8
	switch protoNum {
	case 6: // TCP
		if len(body) < 20 {
			return Record{}, 0, false
		}
		rec.Proto = "tcp"
		rec.SrcPort = int(binary.BigEndian.Uint16(body[0:2]))
		rec.DstPort = int(binary.BigEndian.Uint16(body[2:4]))
		flags = body[13]
		rec.SynSeen = flags&FlagSYN != 0
		if flags&FlagSYN != 0 && flags&FlagACK == 0 {
			rec.State = StateNew
		} else {
			rec.State = StateEstablished
		}
		// A FIN is half-closed: the table closes only after both
		// directions saw FIN (or any RST / a source close event).
		if flags&FlagFIN != 0 {
			rec.FinSeen = true
		}
		if flags&FlagRST != 0 {
			rec.CloseSeen = true
		}
	case 17: // UDP
		if len(body) < 8 {
			return Record{}, 0, false
		}
		rec.Proto = "udp"
		rec.SrcPort = int(binary.BigEndian.Uint16(body[0:2]))
		rec.DstPort = int(binary.BigEndian.Uint16(body[2:4]))
		rec.State = StateEstablished
	case 1: // ICMP: no ports in the transport header; the tuple is the address pair.
		rec.Proto = "icmp"
		rec.SrcPort = 0
		rec.DstPort = 0
		rec.State = StateEstablished
	default:
		return Record{}, 0, false
	}
	if !rec.Valid() {
		return Record{}, 0, false
	}
	return rec, flags, true
}

// ParseFrameDNS extracts (clientIP, qname) from a UDP frame addressed
// to port 53: the endpoint half of the R4 DNS source. Only the
// header and question section of the datagram body are read.
func ParseFrameDNS(frame []byte) (string, string, bool) {
	const ethHeader = 14
	if len(frame) < ethHeader+20+8 {
		return "", "", false
	}
	etherType := binary.BigEndian.Uint16(frame[12:14])
	off := ethHeader
	if etherType == 0x8100 {
		if len(frame) < ethHeader+4+20+8 {
			return "", "", false
		}
		etherType = binary.BigEndian.Uint16(frame[16:18])
		off = ethHeader + 4
	}
	if etherType != 0x0800 {
		return "", "", false
	}
	ip := frame[off:]
	ihl := int(ip[0]&0x0F) * 4
	if ip[0]>>4 != 4 || ihl < 20 || len(ip) < ihl+8 || ip[9] != 17 {
		return "", "", false
	}
	udp := ip[ihl:]
	if int(binary.BigEndian.Uint16(udp[2:4])) != 53 {
		return "", "", false // queries only; responses carry answers we never read
	}
	bodyLen := int(binary.BigEndian.Uint16(udp[4:6])) - 8
	if bodyLen < 12 || 8+bodyLen > len(udp) {
		return "", "", false
	}
	qname, ok := ParseDNSQuestion(udp[8 : 8+bodyLen])
	if !ok {
		return "", "", false
	}
	client := fmt.Sprintf("%d.%d.%d.%d", ip[12], ip[13], ip[14], ip[15])
	return client, qname, true
}
