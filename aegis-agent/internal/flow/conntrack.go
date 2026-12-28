package flow

import (
	"encoding/binary"
	"fmt"
	"net"
)

// Netlink conntrack message parsing (NFNL_SUBSYS_CTNETLINK). This is
// the pure parser half of the Linux primary source: it turns one
// netlink message into a Record. The socket half lives in
// source_linux.go and falls back to AF_PACKET, then /proc, when the
// kernel or the process privileges refuse it.

// Message types inside a ctnetlink batch (enum cntl_msg_types,
// IPCTNL_MSG_CT_NEW=0 first). The subsystem is folded into the high
// byte of the netlink type by nfnetlink.
const (
	ctSubsystem  = 1 // NFNL_SUBSYS_CTNETLINK
	ctMsgNew     = 0 // IPCTNL_MSG_CT_NEW (notifications: new/update)
	ctMsgGet     = 1 // IPCTNL_MSG_CT_GET (dump replies and dump requests)
	ctMsgDelete  = 2 // IPCTNL_MSG_CT_DELETE (destroy notifications)
	nlMsgError   = 2
	nlMsgDone    = 3
	nlaTypeMask  = 0x3fff // strips NLA_F_NESTED and NLA_F_NET_BYTEORDER
	nfgenAFInet  = 2
	nfgenAFInet6 = 10
)

// Attribute types (enum ctattr_type / ctattr_tuple / ctattr_ip /
// ctattr_proto / ctattr_counters). CTA_COUNTERS_ORIG and REPLY are 9
// and 10; 6/7 are CTA_NAT_SRC/CTA_TIMEOUT and are never counters.
const (
	ctaTupleOrig       = 1
	ctaTupleReply      = 2
	ctaStatus          = 3
	ctaProtoInfo       = 4
	ctaCountersOrig    = 9
	ctaCountersReply   = 10
	ctaTupleIP         = 1
	ctaTupleProto      = 2
	ctaTupleIPSrc      = 1
	ctaTupleIPDst      = 2
	ctaTupleIPv6Src    = 3
	ctaTupleIPv6Dst    = 4
	ctaTupleProtoNum   = 1
	ctaTupleProtoSport = 2
	ctaTupleProtoDport = 3
	ctaCountersPackets = 1
	ctaCountersBytes   = 2
	ctaProtoInfoTCP    = 1
	ctaProtoInfoState  = 1
)

// Status bits from enum ip_conntrack_status (uapi
// nf_conntrack_common.h): SEEN_REPLY is bit 1, CONFIRMED bit 3.
const (
	ipsSeenReply = 0x00000002
	ipsConfirmed = 0x00000008
)

// TCP states from enum tcp_conntrack (uapi nf_conntrack_tcp.h).
const (
	tcpConntrackNone        = 0
	tcpConntrackSynSent     = 1
	tcpConntrackSynRecv     = 2
	tcpConntrackEstablished = 3
	tcpConntrackFinWait     = 4
	tcpConntrackCloseWait   = 5
	tcpConntrackLastAck     = 6
	tcpConntrackTimeWait    = 7
	tcpConntrackClose       = 8
	tcpConntrackSynSent2    = 9
)

type attr struct {
	typ  uint16
	data []byte
}

// walkAttrs walks one netlink attribute level, invoking fn per entry.
// NLA_F_NESTED / NLA_F_NET_BYTEORDER flag bits are stripped from the
// type before fn sees it: the kernel sets NLA_F_NESTED on every nested
// CTA_TUPLE_ORIG/CTA_COUNTERS_* attribute.
func walkAttrs(b []byte, fn func(attr)) {
	for len(b) >= 4 {
		length := int(binary.LittleEndian.Uint16(b[0:2]))
		if length < 4 || length > len(b) {
			return
		}
		typ := binary.LittleEndian.Uint16(b[2:4]) & nlaTypeMask
		fn(attr{typ: typ, data: b[4:length]})
		padded := (length + 3) &^ 3
		if padded >= len(b) {
			return
		}
		b = b[padded:]
	}
}

func dotted4(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
}

func beUint16(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	return int(binary.BigEndian.Uint16(b[0:2]))
}

func beUint64(b []byte) int64 {
	if len(b) < 8 {
		return 0
	}
	return int64(binary.BigEndian.Uint64(b[0:8]))
}

// parseConntrackCounters reads the nested CTA_COUNTERS_* attribute.
// Both CTA_COUNTERS_PACKETS and CTA_COUNTERS_BYTES are network order
// u64 values in the kernel's ctnetlink encoding.
func parseConntrackCounters(data []byte) (packets, bytes int64) {
	walkAttrs(data, func(a attr) {
		switch a.typ {
		case ctaCountersPackets:
			packets = beUint64(a.data)
		case ctaCountersBytes:
			bytes = beUint64(a.data)
		}
	})
	return packets, bytes
}

// ParseConntrackMessage parses one netlink message (with its nlmsghdr)
// from a ctnetlink stream. ok=false for messages that are not flow
// entries (errors, done markers, partial writes). Addresses, ports and
// counters are network order; CTA_STATUS is network order too.
func ParseConntrackMessage(msg []byte) (Record, bool) {
	if len(msg) < 16+4 {
		return Record{}, false
	}
	length := int(binary.LittleEndian.Uint32(msg[0:4]))
	msgType := binary.LittleEndian.Uint16(msg[4:6])
	if length < 16+4 || length > len(msg) {
		return Record{}, false
	}
	msg = msg[:length]
	if msgType == nlMsgError || msgType == nlMsgDone {
		return Record{}, false
	}
	subsys := int(msgType >> 8)
	kind := int(msgType & 0xFF)
	if subsys != ctSubsystem {
		return Record{}, false
	}
	// nfgenmsg: family u8, version u8, res_id u16.
	family := msg[16]
	if family != nfgenAFInet && family != nfgenAFInet6 {
		return Record{}, false
	}
	body := msg[16+4:]
	rec := Record{Sensor: SensorConntrack, Direction: DirUnknown, State: StateNew}
	var protoNum, tcpState int
	var srcIP, dstIP string
	var sport, dport int
	var status uint32
	var origPackets, origBytes, replyPackets, replyBytes int64
	walkAttrs(body, func(a attr) {
		switch a.typ {
		case ctaTupleOrig:
			walkAttrs(a.data, func(inner attr) {
				switch inner.typ {
				case ctaTupleIP:
					walkAttrs(inner.data, func(ip attr) {
						switch ip.typ {
						case ctaTupleIPSrc:
							if family == nfgenAFInet {
								srcIP = dotted4(ip.data)
							}
						case ctaTupleIPDst:
							if family == nfgenAFInet {
								dstIP = dotted4(ip.data)
							}
						case ctaTupleIPv6Src:
							if family == nfgenAFInet6 && len(ip.data) >= 16 {
								srcIP = net.IP(ip.data[:16]).String()
							}
						case ctaTupleIPv6Dst:
							if family == nfgenAFInet6 && len(ip.data) >= 16 {
								dstIP = net.IP(ip.data[:16]).String()
							}
						}
					})
				case ctaTupleProto:
					walkAttrs(inner.data, func(pr attr) {
						switch pr.typ {
						case ctaTupleProtoNum:
							if len(pr.data) >= 1 {
								protoNum = int(pr.data[0])
							}
						case ctaTupleProtoSport:
							sport = beUint16(pr.data)
						case ctaTupleProtoDport:
							dport = beUint16(pr.data)
						}
					})
				}
			})
		case ctaStatus:
			if len(a.data) >= 4 {
				status = binary.BigEndian.Uint32(a.data[0:4])
			}
		case ctaProtoInfo:
			walkAttrs(a.data, func(pi attr) {
				if pi.typ != ctaProtoInfoTCP {
					return
				}
				walkAttrs(pi.data, func(t attr) {
					if t.typ == ctaProtoInfoState && len(t.data) >= 1 {
						tcpState = int(t.data[0])
					}
				})
			})
		case ctaCountersOrig:
			p, b := parseConntrackCounters(a.data)
			origPackets += p
			origBytes += b
		case ctaCountersReply:
			p, b := parseConntrackCounters(a.data)
			replyPackets += p
			replyBytes += b
		}
	})
	rec.SrcIP, rec.DstIP = srcIP, dstIP
	rec.Proto = NormalizeProto(fmt.Sprint(protoNum))
	if rec.Proto == "" {
		return Record{}, false
	}
	if rec.Proto == "tcp" || rec.Proto == "udp" {
		rec.SrcPort, rec.DstPort = sport, dport
	}
	// State: TCP protoinfo is authoritative (it distinguishes
	// ESTABLISHED from SYN_SENT/SYN_RECV and reports FIN/RST states).
	// Without it, traffic seen in both directions means established.
	if rec.Proto == "tcp" {
		switch tcpState {
		case tcpConntrackEstablished, tcpConntrackFinWait, tcpConntrackCloseWait, tcpConntrackLastAck:
			rec.State = StateEstablished
		case tcpConntrackTimeWait, tcpConntrackClose:
			rec.State = StateClosed
			rec.CloseSeen = true
			// A closed row only ever closes an entry we already track;
			// TIME_WAIT/CLOSE entries in a startup or refresh dump must
			// not become new zero-counter flows.
			rec.closeOnly = true
		case tcpConntrackSynSent, tcpConntrackSynRecv, tcpConntrackSynSent2:
			rec.State = StateNew
		default:
			if status&ipsSeenReply != 0 {
				rec.State = StateEstablished
			}
		}
	} else if status&ipsSeenReply != 0 {
		rec.State = StateEstablished
	}
	// flow_bytes/flow_packets are the whole flow as the source observed
	// it: both conntrack legs count, matching the AF_PACKET source which
	// sums every captured frame in either direction.
	rec.Packets = origPackets + replyPackets
	rec.Bytes = origBytes + replyBytes
	if kind == ctMsgDelete {
		rec.State = StateClosed
		rec.CloseSeen = true
		rec.closeOnly = true // lifecycle event, never create a new flow
	}
	if !rec.Valid() {
		return Record{}, false
	}
	return rec, true
}

// SplitNetlinkMessages splits a recv buffer into individual netlink
// messages (multipart replies arrive concatenated).
func SplitNetlinkMessages(buf []byte) [][]byte {
	var out [][]byte
	for len(buf) >= 16 {
		length := int(binary.LittleEndian.Uint32(buf[0:4]))
		if length < 16 || length > len(buf) {
			return out
		}
		out = append(out, buf[:length])
		padded := (length + 3) &^ 3
		if padded >= len(buf) {
			return out
		}
		buf = buf[padded:]
	}
	return out
}
