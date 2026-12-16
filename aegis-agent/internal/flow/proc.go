package flow

import (
	"strconv"
	"strings"
)

// ParseNfConntrack parses /proc/net/nf_conntrack text into records.
// The file is root-readable only, so callers treat a read error as a
// declared degradation to the next source, never as an empty flow set.
//
// Line shape (tcp):
//
//	tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=203.0.113.10 sport=51244 dport=443 packets=12 bytes=4096 src=203.0.113.10 dst=10.0.0.5 sport=443 dport=51244 packets=10 bytes=2048 [ASSURED] mark=0 zone=0 use=2
//
// The first tuple/counters pair is the original direction. UDP lines
// carry no state token; absence maps to StateNew.
func ParseNfConntrack(content string) []Record {
	var out []Record
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		proto := NormalizeProto(fields[0])
		if proto == "" {
			continue
		}
		rec := Record{Proto: proto, Sensor: SensorProc, Direction: DirUnknown}
		seenFirstTuple := false
		for _, tok := range fields[1:] {
			switch {
			case tok == "ESTABLISHED":
				rec.State = StateEstablished
			case tok == "TIME_WAIT" || tok == "CLOSE" || tok == "CLOSE_WAIT":
				rec.State = StateClosed
			case tok == "SYN_SENT" || tok == "SYN_RECV" || tok == "FIN_WAIT" || tok == "LAST_ACK":
				rec.State = StateNew
			}
			key, value, found := strings.Cut(tok, "=")
			if !found {
				continue
			}
			if !seenFirstTuple {
				switch key {
				case "src":
					rec.SrcIP = value
				case "dst":
					rec.DstIP = value
				case "sport":
					rec.SrcPort, _ = strconv.Atoi(value)
				case "dport":
					rec.DstPort, _ = strconv.Atoi(value)
					seenFirstTuple = true
				}
				continue
			}
			// Reply tuple: only original-direction counters are kept,
			// the table merges by tuple identity anyway.
			switch key {
			case "packets":
				if n, err := strconv.ParseInt(value, 10, 64); err == nil && rec.Packets == 0 {
					rec.Packets = n
				}
			case "bytes":
				if n, err := strconv.ParseInt(value, 10, 64); err == nil && rec.Bytes == 0 {
					rec.Bytes = n
				}
			}
		}
		// Original counters precede the reply tuple in the line, so a
		// second pass over the first pair is needed when the loop
		// above consumed them as reply values. Reparse strictly:
		rec2 := parseNfCounters(fields, rec)
		if rec2.Bytes != 0 || rec2.Packets != 0 {
			rec.Bytes, rec.Packets = rec2.Bytes, rec2.Packets
		}
		if rec.Valid() {
			out = append(out, rec)
		}
	}
	return out
}

func parseNfCounters(fields []string, rec Record) Record {
	pairs := 0
	for _, tok := range fields {
		key, value, found := strings.Cut(tok, "=")
		if !found {
			continue
		}
		switch key {
		case "src":
			pairs++
			if pairs == 1 {
				rec.SrcIP = value
			}
		case "dst":
			if pairs == 1 {
				rec.DstIP = value
			}
		case "sport":
			if pairs == 1 {
				rec.SrcPort, _ = strconv.Atoi(value)
			}
		case "dport":
			if pairs == 1 {
				rec.DstPort, _ = strconv.Atoi(value)
			}
		case "packets":
			if pairs == 1 {
				rec.Packets, _ = strconv.ParseInt(value, 10, 64)
			}
		case "bytes":
			if pairs == 1 {
				rec.Bytes, _ = strconv.ParseInt(value, 10, 64)
			}
		}
	}
	return rec
}

// ParseProcNet parses /proc/net/tcp or /proc/net/udp content (IPv4).
// Addresses and ports are hex; the port is the low 16 bits after the
// colon. Counters are not exposed by these files, so they stay zero
// and the table treats the record as presence-only evidence.
func ParseProcNet(content string, proto string) []Record {
	proto = NormalizeProto(proto)
	if proto == "" {
		return nil
	}
	var out []Record
	for i, line := range strings.Split(content, "\n") {
		if i == 0 {
			continue // header
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		srcIP, srcPort, ok1 := parseHexAddrPort(fields[1])
		dstIP, dstPort, ok2 := parseHexAddrPort(fields[2])
		if !ok1 || !ok2 {
			continue
		}
		rec := Record{
			SrcIP: srcIP, SrcPort: srcPort,
			DstIP: dstIP, DstPort: dstPort,
			Proto: proto, Sensor: SensorProc, Direction: DirUnknown,
		}
		switch fields[3] {
		case "01": // ESTABLISHED
			rec.State = StateEstablished
		case "05": // TIME_WAIT
			rec.State = StateClosed
		case "0A": // LISTEN: a socket, not a flow yet
			continue
		default:
			rec.State = StateNew
		}
		// fields[9] is the inode; the owning pid is not derivable
		// from the file alone, so OwnerPID stays zero (unknown).
		if rec.Valid() {
			out = append(out, rec)
		}
	}
	return out
}

func parseHexAddrPort(s string) (string, int, bool) {
	addrHex, portHex, found := strings.Cut(s, ":")
	if !found || len(addrHex) != 8 {
		return "", 0, false
	}
	port, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	v, err := strconv.ParseUint(addrHex, 16, 32)
	if err != nil {
		return "", 0, false
	}
	// /proc/net/tcp stores the IPv4 address little-endian.
	ip := []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
	return strings.Join(intsToStrings(ip), "."), int(port), true
}

func intsToStrings(b []byte) []string {
	out := make([]string, len(b))
	for i, v := range b {
		out[i] = strconv.Itoa(int(v))
	}
	return out
}
