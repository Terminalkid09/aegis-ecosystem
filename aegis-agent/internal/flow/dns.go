package flow

import (
	"encoding/binary"
	"net"
	"strings"
	"unicode/utf8"
)

// RFC 1035 bounds: a wire-format name is at most 255 octets including
// length octets and the root label; its dotted presentation is at most
// 253 characters, with each label at most 63 bytes.
const (
	maxDNSNameWire = 255
	maxDNSQnameLen = 253
)

// ParseDNSQuestion extracts the qname from a DNS query header +
// question section (the R4 endpoint source). Answers, non-standard
// opcodes and any section after the question are never read. ok=false
// on malformed input, truncation, compression loops, response flags,
// an overlong name or an empty/unprintable label.
func ParseDNSQuestion(msg []byte) (string, bool) {
	if len(msg) < 12 {
		return "", false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 != 0 || flags&0x7800 != 0 {
		return "", false
	}
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	if qdcount < 1 {
		return "", false
	}
	name, consumed, ok := readDNSName(msg, 12)
	if !ok || consumed < 0 {
		return "", false
	}
	// Need QTYPE+QCLASS after the name to trust the shape.
	if 12+consumed+4 > len(msg) {
		return "", false
	}
	return name, true
}

// readDNSName reads a (possibly compressed) DNS name starting at off.
// It returns the dotted name and bytes consumed in the original
// stream (a compression pointer counts as 2). Loops are rejected by
// a jump budget, and the expanded wire form is capped at the RFC
// 1035 limit so a hostile 64 KiB datagram cannot queue an 8 KiB name.
func readDNSName(msg []byte, off int) (string, int, bool) {
	var labels []string
	pos := off
	jumped := false
	jumpEnd := -1
	jumps := 0
	wire := 0
	for {
		if pos < 0 || pos >= len(msg) {
			return "", 0, false
		}
		length := int(msg[pos])
		switch {
		case length == 0:
			if wire+1 > maxDNSNameWire {
				return "", 0, false
			}
			if !jumped {
				jumpEnd = pos - off + 1
			}
			if len(labels) == 0 {
				return "", 0, false
			}
			name := strings.Join(labels, ".")
			if !validQnameText(name) {
				return "", 0, false
			}
			return name, jumpEnd, true
		case length&0xC0 == 0xC0:
			if pos+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3FFF)
			jumps++
			if jumps > 8 {
				return "", 0, false
			}
			if !jumped {
				jumpEnd = pos - off + 2
				jumped = true
			}
			pos = ptr
		case length&0xC0 != 0:
			return "", 0, false
		default:
			pos++
			if pos+length > len(msg) {
				return "", 0, false
			}
			label := msg[pos : pos+length]
			for _, c := range label {
				if c <= 0x20 || c == 0x7f || c == '.' {
					return "", 0, false
				}
			}
			if !utf8.Valid(label) {
				return "", 0, false
			}
			wire += 1 + length
			if wire+1 > maxDNSNameWire {
				return "", 0, false
			}
			labels = append(labels, string(label))
			pos += length
		}
		if len(labels) > 127 {
			return "", 0, false
		}
	}
}

// validQnameText checks the dotted presentation produced by the DNS
// parser or read from a resolver log: 1..253 printable UTF-8 chars,
// non-empty labels of 1..63 bytes, no leading/trailing dot.
func validQnameText(qname string) bool {
	if len(qname) == 0 || len(qname) > maxDNSQnameLen || qname[0] == '.' || qname[len(qname)-1] == '.' {
		return false
	}
	for _, label := range strings.Split(qname, ".") {
		if len(label) == 0 || len(label) > 63 || !utf8.ValidString(label) {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c <= 0x20 || c == 0x7f {
				return false
			}
		}
	}
	return true
}

// ParseResolverLogLine extracts (clientIP, qname) from one dnsmasq
// query log line, the R4 router source:
//
//	dnsmasq[912]: query[A] example.com from 192.168.1.10
//	dnsmasq[912]: query[AAAA] a.b.example from 10.0.0.5
//
// Lines that are not queries, carry an invalid client address or
// qname, or exceed the DNS name bound return ok=false. The client is
// returned in canonical form so it matches flow source addresses.
func ParseResolverLogLine(line string) (string, string, bool) {
	idx := strings.Index(line, "query[")
	if idx < 0 {
		return "", "", false
	}
	rest := line[idx+len("query["):]
	end := strings.Index(rest, "]")
	if end < 0 {
		return "", "", false
	}
	fields := strings.Fields(rest[end+1:])
	// fields: [<qname>, "from", <clientIP>]
	for i, f := range fields {
		if f == "from" && i+1 < len(fields) && i >= 1 {
			qname := strings.TrimSuffix(fields[i-1], ".")
			if !validQnameText(qname) {
				return "", "", false
			}
			ip := net.ParseIP(fields[i+1])
			if ip == nil {
				return "", "", false
			}
			if v4 := ip.To4(); v4 != nil {
				return v4.String(), qname, true
			}
			return ip.String(), qname, true
		}
	}
	return "", "", false
}
