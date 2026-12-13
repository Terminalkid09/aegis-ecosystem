package flow

import (
	"encoding/binary"
	"fmt"
)

// Netlink conntrack message parsing (NFNL_SUBSYS_CTNETLINK). This is
// the pure parser half of the Linux primary source: it turns one
// netlink message into a Record. The socket half lives in
// source_linux.go and falls back to AF_PACKET, then /proc, when the
// kernel or the process privileges refuse it.

// Message types inside a ctnetlink batch (enum ctnetlink_msg_types,
// IPCTNL_MSG_MIN=0 first). The subsystem is folded into the high byte
// of the netlink type by nfnetlink.
const (
	ctSubsystem  = 1 // NFNL_SUBSYS_CTNETLINK
	ctMsgNew     = 1
	ctMsgUpdate  = 2
	ctMsgDestroy = 3
	nlMsgError   = 2
	nlMsgDone    = 3
)

// Attribute types (enum cta_type / cta_tuple / cta_proto / cta_counters).
const (
	ctaTupleIP         = 1
	ctaTupleProto      = 2
	ctaStatus          = 3
	ctaProtoInfo       = 4
	ctaCountersOrig    = 6
	ctaCountersReply   = 7
	ctaTupleIPSrc      = 1
	ctaTupleIPDst      = 2
	ctaTupleProtoNum   = 1
	ctaTupleProtoSport = 2
	ctaTupleProtoDport = 3
	ctaCountersPackets = 1
	ctaCountersBytes   = 2
)

// IPS_CONFIRMED in CTA_STATUS marks a confirmed-established entry.
const ipsConfirmed = 0x00000002

type attr struct {
	typ  uint16
	data []byte
}

// walkAttrs walks one netlink attribute level, invoking fn per entry.
func walkAttrs(b []byte, fn func(attr)) {
	for len(b) >= 4 {
		length := int(binary.LittleEndian.Uint16(b[0:2]))
		if length < 4 || length > len(b) {
			return
		}
		fn(attr{typ: binary.LittleEndian.Uint16(b[2:4]), data: b[4:length]})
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

// ParseConntrackMessage parses one netlink message (with its nlmsghdr)
// from a ctnetlink stream. ok=false for messages that are not flow
// entries (errors, done markers, partial writes). Counters in
// ctnetlink are carried in host byte order inside the attribute;
// addresses and ports are network order.
func ParseConntrackMessage(msg []byte) (Record, bool) {
	if len(msg) < 16+4 {
		return Record{}, false
	}
	length := int(binary.LittleEndian.Uint32(msg[0:4]))
	msgType := binary.LittleEndian.Uint16(msg[4:6])
	if length < 4 || length > len(msg) {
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
	body := msg[16+4:]
	rec := Record{Sensor: SensorConntrack, Direction: DirUnknown, State: StateNew}
	var protoNum int
	walkAttrs(body, func(a attr) {
		switch a.typ {
		case ctaTupleIP:
			walkAttrs(a.data, func(inner attr) {
				switch inner.typ {
				case ctaTupleIPSrc:
					rec.SrcIP = dotted4(inner.data)
				case ctaTupleIPDst:
					rec.DstIP = dotted4(inner.data)
				}
			})
		case ctaTupleProto:
			walkAttrs(a.data, func(inner attr) {
				switch inner.typ {
				case ctaTupleProtoNum:
					if len(inner.data) >= 1 {
						protoNum = int(inner.data[0])
					}
				case ctaTupleProtoSport:
					rec.SrcPort = beUint16(inner.data)
				case ctaTupleProtoDport:
					rec.DstPort = beUint16(inner.data)
				}
			})
		case ctaStatus:
			if len(a.data) >= 4 && binary.LittleEndian.Uint32(a.data[0:4])&ipsConfirmed != 0 {
				rec.State = StateEstablished
			}
		case ctaCountersOrig:
			walkAttrs(a.data, func(inner attr) {
				switch inner.typ {
				case ctaCountersPackets:
					rec.Packets = beUint64(inner.data)
				case ctaCountersBytes:
					rec.Bytes = beUint64(inner.data)
				}
			})
		}
	})
	rec.Proto = NormalizeProto(fmt.Sprint(protoNum))
	if rec.Proto == "" && protoNum != 0 {
		return Record{}, false
	}
	if kind == ctMsgDestroy {
		rec.State = StateClosed
		rec.CloseSeen = true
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
