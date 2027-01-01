package flow

import (
	"encoding/binary"
	"math"
	"net"
)

const nlaFNested = 0x8000

func appendNLA(dst []byte, typ uint16, data []byte) []byte {
	l := 4 + len(data)
	start := len(dst)
	dst = append(dst, make([]byte, (l+3)&^3)...)
	binary.LittleEndian.PutUint16(dst[start:start+2], uint16(l))
	binary.LittleEndian.PutUint16(dst[start+2:start+4], typ)
	copy(dst[start+4:], data)
	return dst
}

func appendNLANest(dst []byte, typ uint16, body []byte) []byte {
	return appendNLA(dst, typ|nlaFNested, body)
}

// conntrackGetRequest builds one targeted IPCTNL_MSG_CT_GET request for
// a live TCP or UDP tuple. The reply carries the same counters and state
// as a dump row without transferring unrelated closed conntrack rows.
func conntrackGetRequest(tuple flowKey, seq uint32) []byte {
	src := net.ParseIP(tuple.SrcIP)
	dst := net.ParseIP(tuple.DstIP)
	if src == nil || dst == nil {
		return nil
	}
	family := byte(nfgenAFInet)
	var ipAttrs []byte
	if v4 := src.To4(); v4 != nil {
		d4 := dst.To4()
		if d4 == nil {
			return nil
		}
		ipAttrs = appendNLA(ipAttrs, ctaTupleIPSrc, v4)
		ipAttrs = appendNLA(ipAttrs, ctaTupleIPDst, d4)
	} else {
		family = nfgenAFInet6
		v6 := src.To16()
		d6 := dst.To16()
		if v6 == nil || d6 == nil {
			return nil
		}
		ipAttrs = appendNLA(ipAttrs, ctaTupleIPv6Src, v6)
		ipAttrs = appendNLA(ipAttrs, ctaTupleIPv6Dst, d6)
	}
	var protoNum byte
	switch tuple.Proto {
	case "tcp":
		protoNum = 6
	case "udp":
		protoNum = 17
	default:
		return nil
	}
	var protoAttrs []byte
	protoAttrs = appendNLA(protoAttrs, ctaTupleProtoNum, []byte{protoNum})
	var ports [2]byte
	binary.BigEndian.PutUint16(ports[:], uint16(tuple.SrcPort))
	protoAttrs = appendNLA(protoAttrs, ctaTupleProtoSport, ports[:])
	binary.BigEndian.PutUint16(ports[:], uint16(tuple.DstPort))
	protoAttrs = appendNLA(protoAttrs, ctaTupleProtoDport, ports[:])
	var tupleAttrs []byte
	tupleAttrs = appendNLANest(tupleAttrs, ctaTupleIP, ipAttrs)
	tupleAttrs = appendNLANest(tupleAttrs, ctaTupleProto, protoAttrs)
	msg := make([]byte, 16+4, 128)
	msg[16] = family
	msg = appendNLANest(msg, ctaTupleOrig, tupleAttrs)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.LittleEndian.PutUint16(msg[4:6], uint16(ctSubsystem<<8|ctMsgGet))
	binary.LittleEndian.PutUint16(msg[6:8], uint16(1)) // NLM_F_REQUEST
	binary.LittleEndian.PutUint32(msg[8:12], seq)
	return msg
}

// conntrackGetV4Template is one IPv4 TCP GET request body; the per-tuple
// path patches only IP, ports, protocol, sequence and the outer length.
// Building many requests into one send buffer avoids thousands of netlink
// send syscalls per refresh on large tables.
var conntrackGetV4Template = func() []byte {
	b := conntrackGetRequest(flowKey{Proto: "tcp", SrcIP: "0.0.0.0", DstIP: "0.0.0.0", SrcPort: 1, DstPort: 1}, 0)
	if len(b) != 72 {
		return nil
	}
	return b
}()

func appendConntrackGetV4Request(dst []byte, tuple flowKey, seq uint32) ([]byte, bool) {
	if len(conntrackGetV4Template) != 72 {
		return dst, false
	}
	src, ok := parseIPv4Fast(tuple.SrcIP)
	if !ok {
		return dst, false
	}
	dstIP, ok := parseIPv4Fast(tuple.DstIP)
	if !ok {
		return dst, false
	}
	if tuple.SrcPort <= 0 || tuple.SrcPort > 65535 || tuple.DstPort <= 0 || tuple.DstPort > 65535 {
		return dst, false
	}
	var proto byte
	switch tuple.Proto {
	case "tcp":
		proto = 6
	case "udp":
		proto = 17
	default:
		return dst, false
	}
	start := len(dst)
	dst = append(dst, conntrackGetV4Template...)
	m := dst[start:]
	binary.BigEndian.PutUint32(m[32:36], src)
	binary.BigEndian.PutUint32(m[40:44], dstIP)
	m[52] = proto
	binary.BigEndian.PutUint16(m[60:62], uint16(tuple.SrcPort))
	binary.BigEndian.PutUint16(m[68:70], uint16(tuple.DstPort))
	binary.LittleEndian.PutUint32(m[8:12], seq)
	return dst, true
}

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

// nextAttr decodes one netlink attribute level without closures. done=true
// with ok=true marks the clean end of the buffer; ok=false reports a
// truncated attribute or unaligned trailing bytes, so malformed nested
// attributes are never silently skipped.
func nextAttr(b []byte) (a attr, rest []byte, ok, done bool) {
	if len(b) == 0 {
		return a, nil, true, true
	}
	if len(b) < 4 {
		return a, nil, false, false
	}
	length := int(binary.LittleEndian.Uint16(b[0:2]))
	if length < 4 || length > len(b) {
		return a, nil, false, false
	}
	padded := (length + 3) &^ 3
	if padded > len(b) {
		return a, nil, false, false
	}
	a = attr{typ: binary.LittleEndian.Uint16(b[2:4]) & nlaTypeMask, data: b[4:length]}
	return a, b[padded:], true, false
}

// walkAttrs walks one netlink attribute level, invoking fn per entry.
// NLA_F_NESTED / NLA_F_NET_BYTEORDER flag bits are stripped from the
// type before fn sees it: the kernel sets NLA_F_NESTED on every nested
// CTA_TUPLE_ORIG/CTA_COUNTERS_* attribute. It returns false when the
// buffer is truncated or has unaligned trailing bytes, so a malformed
// nested attribute is never silently skipped.
func walkAttrs(b []byte, fn func(attr)) bool {
	for {
		a, rest, ok, done := nextAttr(b)
		if !ok {
			return false
		}
		if done {
			return true
		}
		fn(a)
		b = rest
	}
}

// ipCache is a small direct-mapped string interner for parsed addresses.
// The listener reuses it across messages so repeated host/peer addresses
// do not allocate a new string for every conntrack notification. A nil
// cache preserves the plain allocation behavior for the exported parser.
type ipCache struct {
	v4 [256]ipCache4
	v6 [64]ipCache6
}

type ipCache4 struct {
	key [4]byte
	str string
}

type ipCache6 struct {
	key [16]byte
	str string
}

func (c *ipCache) dotted4(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	if c == nil {
		return dotted4(b)
	}
	var key [4]byte
	copy(key[:], b[:4])
	idx := (int(key[0])*31 ^ int(key[1])*17 ^ int(key[2])*7 ^ int(key[3])) & 255
	slot := &c.v4[idx]
	if slot.str != "" && slot.key == key {
		return slot.str
	}
	s := dotted4(b)
	slot.key, slot.str = key, s
	return s
}

func (c *ipCache) ipv6String(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	if c == nil {
		return net.IP(b[:16]).String()
	}
	var key [16]byte
	copy(key[:], b[:16])
	idx := 0
	for _, x := range key {
		idx = (idx*33 + int(x)) & 63
	}
	slot := &c.v6[idx]
	if slot.str != "" && slot.key == key {
		return slot.str
	}
	s := net.IP(b[:16]).String()
	slot.key, slot.str = key, s
	return s
}

func dotted4(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	var buf [15]byte
	n := 0
	for i := 0; i < 4; i++ {
		if i > 0 {
			buf[n] = '.'
			n++
		}
		v := b[i]
		switch {
		case v >= 100:
			buf[n] = '0' + v/100
			n++
			v %= 100
			buf[n] = '0' + v/10
			n++
			buf[n] = '0' + v%10
			n++
		case v >= 10:
			buf[n] = '0' + v/10
			n++
			buf[n] = '0' + v%10
			n++
		default:
			buf[n] = '0' + v
			n++
		}
	}
	return string(buf[:n])
}

func beUint16(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	return int(binary.BigEndian.Uint16(b[0:2]))
}

// parseConntrackCounters reads the nested CTA_COUNTERS_* attribute.
// Both CTA_COUNTERS_PACKETS and CTA_COUNTERS_BYTES are network order
// u64 values in the kernel's ctnetlink encoding. ok=false reports a
// truncated attribute or a malformed nested attribute list.
func parseConntrackCounters(data []byte) (packets, bytes uint64, ok bool) {
	rest := data
	for {
		a, next, attrOK, done := nextAttr(rest)
		if !attrOK {
			return 0, 0, false
		}
		if done {
			return packets, bytes, true
		}
		rest = next
		switch a.typ {
		case ctaCountersPackets:
			if len(a.data) < 8 {
				return 0, 0, false
			}
			packets = binary.BigEndian.Uint64(a.data[:8])
		case ctaCountersBytes:
			if len(a.data) < 8 {
				return 0, 0, false
			}
			bytes = binary.BigEndian.Uint64(a.data[:8])
		}
	}
}

func addConntrackCounter(dst *int64, add uint64) bool {
	if add > uint64(math.MaxInt64-*dst) {
		return false
	}
	*dst += int64(add)
	return true
}

func parseConntrackTupleOrig(data []byte, family byte, cache *ipCache,
	srcIP, dstIP *string, protoNum, sport, dport *int) bool {
	rest := data
	for {
		inner, next, ok, done := nextAttr(rest)
		if !ok {
			return false
		}
		if done {
			return true
		}
		rest = next
		switch inner.typ {
		case ctaTupleIP:
			ipRest := inner.data
			for {
				ip, ipNext, ipOK, ipDone := nextAttr(ipRest)
				if !ipOK {
					return false
				}
				if ipDone {
					break
				}
				ipRest = ipNext
				switch ip.typ {
				case ctaTupleIPSrc:
					if family == nfgenAFInet {
						if len(ip.data) < 4 {
							return false
						}
						*srcIP = cache.dotted4(ip.data)
					}
				case ctaTupleIPDst:
					if family == nfgenAFInet {
						if len(ip.data) < 4 {
							return false
						}
						*dstIP = cache.dotted4(ip.data)
					}
				case ctaTupleIPv6Src:
					if family == nfgenAFInet6 {
						if len(ip.data) < 16 {
							return false
						}
						*srcIP = cache.ipv6String(ip.data)
					}
				case ctaTupleIPv6Dst:
					if family == nfgenAFInet6 {
						if len(ip.data) < 16 {
							return false
						}
						*dstIP = cache.ipv6String(ip.data)
					}
				}
			}
		case ctaTupleProto:
			prRest := inner.data
			for {
				pr, prNext, prOK, prDone := nextAttr(prRest)
				if !prOK {
					return false
				}
				if prDone {
					break
				}
				prRest = prNext
				switch pr.typ {
				case ctaTupleProtoNum:
					if len(pr.data) < 1 {
						return false
					}
					*protoNum = int(pr.data[0])
				case ctaTupleProtoSport:
					if len(pr.data) < 2 {
						return false
					}
					*sport = beUint16(pr.data)
				case ctaTupleProtoDport:
					if len(pr.data) < 2 {
						return false
					}
					*dport = beUint16(pr.data)
				}
			}
		}
	}
}

func parseConntrackProtoInfo(data []byte, tcpState *int) bool {
	rest := data
	for {
		pi, next, ok, done := nextAttr(rest)
		if !ok {
			return false
		}
		if done {
			return true
		}
		rest = next
		if pi.typ != ctaProtoInfoTCP {
			continue
		}
		tcpRest := pi.data
		for {
			t, tNext, tOK, tDone := nextAttr(tcpRest)
			if !tOK {
				return false
			}
			if tDone {
				break
			}
			tcpRest = tNext
			if t.typ != ctaProtoInfoState {
				continue
			}
			if len(t.data) < 1 {
				return false
			}
			*tcpState = int(t.data[0])
		}
	}
}

// ParseConntrackMessage parses one netlink message (with its nlmsghdr)
// from a ctnetlink stream. ok=false for messages that are not flow
// entries (errors, done markers, partial writes), have malformed or
// truncated attributes, or counters that do not fit non-negative int64.
// Addresses, ports and counters are network order; CTA_STATUS is
// network order too.
func ParseConntrackMessage(msg []byte) (Record, bool) {
	return parseConntrackMessage(msg, nil)
}

func parseConntrackMessage(msg []byte, cache *ipCache) (Record, bool) {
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
	if rec, ok := parseConntrackFixed(msg, msgType, cache); ok {
		return rec, true
	}
	body := msg[16+4:]
	rec := Record{Sensor: SensorConntrack, Direction: DirUnknown, State: StateNew}
	var protoNum, tcpState int
	var srcIP, dstIP string
	var sport, dport int
	var status uint32
	var origPackets, origBytes, replyPackets, replyBytes int64
	valid := true
	sawOrig := false
	rest := body
	for {
		a, next, ok, done := nextAttr(rest)
		if !ok {
			valid = false
			break
		}
		if done {
			break
		}
		rest = next
		switch a.typ {
		case ctaTupleOrig:
			if sawOrig {
				valid = false
				break
			}
			sawOrig = true
			if !parseConntrackTupleOrig(a.data, family, cache, &srcIP, &dstIP, &protoNum, &sport, &dport) {
				valid = false
			}
		case ctaStatus:
			if len(a.data) < 4 {
				valid = false
				break
			}
			status = binary.BigEndian.Uint32(a.data[0:4])
		case ctaProtoInfo:
			if !parseConntrackProtoInfo(a.data, &tcpState) {
				valid = false
			}
		case ctaCountersOrig:
			p, b, ok := parseConntrackCounters(a.data)
			if !ok || !addConntrackCounter(&origPackets, p) || !addConntrackCounter(&origBytes, b) {
				valid = false
			}
		case ctaCountersReply:
			p, b, ok := parseConntrackCounters(a.data)
			if !ok || !addConntrackCounter(&replyPackets, p) || !addConntrackCounter(&replyBytes, b) {
				valid = false
			}
		}
		if !valid {
			break
		}
	}
	if !valid {
		return Record{}, false
	}
	rec.SrcIP, rec.DstIP = srcIP, dstIP
	switch protoNum {
	case 6:
		rec.Proto = "tcp"
	case 17:
		rec.Proto = "udp"
	case 1, 58:
		rec.Proto = "icmp"
	default:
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
			rec.SynSeen = true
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
	// sums every captured frame in either direction. Overflow in either
	// leg or in the combined total is rejected, never wrapped.
	rec.Packets = origPackets
	rec.Bytes = origBytes
	if !addConntrackCounter(&rec.Packets, uint64(replyPackets)) ||
		!addConntrackCounter(&rec.Bytes, uint64(replyBytes)) {
		return Record{}, false
	}
	if kind == ctMsgDelete {
		rec.State = StateClosed
		rec.CloseSeen = true
		rec.closeOnly = true // lifecycle event, never create a new flow
	}
	// The parser constructs canonical IP strings, validated protocol,
	// non-negative counters, and valid state/sensor/direction values.
	// Check the remaining invariants directly so Observe does not run
	// the full Record.Valid pass again for every notification.
	if !sawOrig || srcIP == "" || dstIP == "" {
		return Record{}, false
	}
	if rec.Proto == "tcp" || rec.Proto == "udp" {
		if rec.SrcPort <= 0 || rec.DstPort <= 0 {
			return Record{}, false
		}
	}
	rec.validated = true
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
