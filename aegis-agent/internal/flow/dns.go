package flow

import (
	"encoding/binary"
	"strings"
)

// ParseDNSQuestion extracts the qname from a DNS message header +
// question section (the R4 endpoint source). Answers and any section
// after the question are never read. ok=false on malformed input,
// truncation, compression loops or an empty name.
func ParseDNSQuestion(msg []byte) (string, bool) {
	if len(msg) < 12 {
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
// a jump budget.
func readDNSName(msg []byte, off int) (string, int, bool) {
	var labels []string
	pos := off
	jumped := false
	jumpEnd := -1
	jumps := 0
	for {
		if pos < 0 || pos >= len(msg) {
			return "", 0, false
		}
		length := int(msg[pos])
		switch {
		case length == 0:
			if !jumped {
				jumpEnd = pos - off + 1
			}
			if len(labels) == 0 {
				return "", 0, false
			}
			return strings.Join(labels, "."), jumpEnd, true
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
			labels = append(labels, string(msg[pos:pos+length]))
			pos += length
		}
		if len(labels) > 127 {
			return "", 0, false
		}
	}
}

// ParseResolverLogLine extracts (clientIP, qname) from one dnsmasq
// query log line, the R4 router source:
//
//	dnsmasq[912]: query[A] example.com from 192.168.1.10
//	dnsmasq[912]: query[AAAA] a.b.example from 10.0.0.5
//
// Lines that are not queries return ok=false.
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
			if qname == "" {
				return "", "", false
			}
			return fields[i+1], qname, true
		}
	}
	return "", "", false
}
