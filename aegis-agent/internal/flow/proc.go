package flow

import (
	"fmt"
	"net"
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
// The first tuple is the original direction. Counters from both legs
// are summed so flow_bytes/flow_packets mean the whole flow, matching
// the conntrack netlink and AF_PACKET sources. TIME_WAIT/CLOSE rows
// are skipped: they are lingering dead entries, not live flows.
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
		rec := Record{Proto: proto, Sensor: SensorProc, Direction: DirUnknown, State: StateNew}
		type leg struct {
			src, dst       string
			sport, dport   int
			packets, bytes int64
		}
		var legs []leg
		cur := -1
		skip := false
		invalid := false
		for _, tok := range fields[3:] {
			switch tok {
			case "ESTABLISHED":
				rec.State = StateEstablished
				continue
			case "SYN_SENT", "SYN_RECV", "RETRANS", "UNACK":
				rec.State = StateNew
				continue
			case "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "CLOSING":
				rec.State = StateEstablished
				continue
			case "TIME_WAIT", "CLOSE":
				skip = true
				continue
			}
			key, value, found := strings.Cut(tok, "=")
			if !found {
				continue
			}
			if key == "src" {
				legs = append(legs, leg{})
				cur = len(legs) - 1
			}
			if cur < 0 {
				continue
			}
			switch key {
			case "src":
				legs[cur].src = value
			case "dst":
				legs[cur].dst = value
			case "sport":
				legs[cur].sport, _ = strconv.Atoi(value)
			case "dport":
				legs[cur].dport, _ = strconv.Atoi(value)
			case "packets":
				v, ok := parseNfConntrackCounter(value)
				if !ok {
					invalid = true
					continue
				}
				legs[cur].packets = v
			case "bytes":
				v, ok := parseNfConntrackCounter(value)
				if !ok {
					invalid = true
					continue
				}
				legs[cur].bytes = v
			}
		}
		if skip || invalid || len(legs) == 0 {
			continue
		}
		rec.SrcIP, rec.DstIP = legs[0].src, legs[0].dst
		if proto == "tcp" || proto == "udp" {
			rec.SrcPort, rec.DstPort = legs[0].sport, legs[0].dport
		}
		for _, l := range legs {
			if !addConntrackCounter(&rec.Packets, uint64(l.packets)) ||
				!addConntrackCounter(&rec.Bytes, uint64(l.bytes)) {
				invalid = true
				break
			}
		}
		if invalid {
			continue
		}
		if rec.Valid() {
			out = append(out, rec)
		}
	}
	return out
}

func parseNfConntrackCounter(value string) (int64, bool) {
	v, err := strconv.ParseInt(value, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

// ParseProcNet parses /proc/net/tcp, tcp6, udp or udp6 content, IPv4
// and IPv6. Addresses are hex; /proc/net/tcp stores IPv4 address bytes
// little-endian and tcp6 stores four little-endian 32-bit words.
//
// These files expose no byte/packet counters, so counters stay zero
// (omitted on the wire) and the table treats the record as presence-only
// evidence. A TCP row whose local port has a LISTEN socket is oriented
// as the accepted inbound leg; other rows are outbound from the local
// endpoint. Loopback rows stay direction=unknown. TIME_WAIT/CLOSE and
// LISTEN rows are skipped instead of becoming zero-counter closed noise.
func ParseProcNet(content string, proto string) []Record {
	proto = NormalizeProto(proto)
	if proto == "" {
		return nil
	}
	type row struct {
		localIP    string
		localPort  int
		remoteIP   string
		remotePort int
		state      string
	}
	listenPorts := make(map[listenerKey]bool)
	var rows []row
	for i, line := range strings.Split(content, "\n") {
		if i == 0 {
			continue // header
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		localIP, localPort, ok1 := parseProcAddr(fields[1])
		if !ok1 {
			continue
		}
		state := fields[3]
		if state == "0A" { // LISTEN: a socket, not a flow yet
			if proto == "tcp" {
				listenPorts[listenerKey{ip: localIP, port: localPort}] = true
			}
			continue
		}
		remoteIP, remotePort, ok2 := parseProcAddr(fields[2])
		if !ok2 || remotePort == 0 || remoteIP == "0.0.0.0" || remoteIP == "::" {
			continue
		}
		rows = append(rows, row{
			localIP: localIP, localPort: localPort,
			remoteIP: remoteIP, remotePort: remotePort,
			state: state,
		})
	}
	var out []Record
	for _, r := range rows {
		switch r.state {
		case "06", "07", "0A": // TIME_WAIT, CLOSE, LISTEN
			continue
		}
		rec := Record{Proto: proto, Sensor: SensorProc}
		loopback := isLoopbackIP(r.localIP) && isLoopbackIP(r.remoteIP)
		if proto == "tcp" && isListenerFor(listenPorts, r.localIP, r.localPort) {
			rec.SrcIP, rec.SrcPort = r.remoteIP, r.remotePort
			rec.DstIP, rec.DstPort = r.localIP, r.localPort
			rec.Direction = DirInbound
		} else {
			rec.SrcIP, rec.SrcPort = r.localIP, r.localPort
			rec.DstIP, rec.DstPort = r.remoteIP, r.remotePort
			rec.Direction = DirOutbound
		}
		if loopback {
			rec.Direction = DirUnknown
		}
		switch r.state {
		case "01":
			rec.State = StateEstablished
		case "02", "03", "0C":
			rec.State = StateNew
		case "04", "05", "08", "09", "0B":
			rec.State = StateEstablished // closing but still present
		default:
			continue // unknown state code: never invent a live flow
		}
		// fields[9] is the inode; the owning pid is not derivable
		// from the file alone, so OwnerPID stays zero (unknown).
		if rec.Valid() {
			out = append(out, rec)
		}
	}
	return out
}

func parseProcAddr(s string) (string, int, bool) {
	addrHex, portHex, found := strings.Cut(s, ":")
	if !found {
		return "", 0, false
	}
	port, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	switch len(addrHex) {
	case 8:
		v, err := strconv.ParseUint(addrHex, 16, 32)
		if err != nil {
			return "", 0, false
		}
		// /proc/net/tcp stores the IPv4 address little-endian.
		ip := []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
		return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]), int(port), true
	case 32:
		raw := make([]byte, 16)
		for w := 0; w < 4; w++ {
			v, err := strconv.ParseUint(addrHex[w*8:(w+1)*8], 16, 32)
			if err != nil {
				return "", 0, false
			}
			raw[w*4] = byte(v)
			raw[w*4+1] = byte(v >> 8)
			raw[w*4+2] = byte(v >> 16)
			raw[w*4+3] = byte(v >> 24)
		}
		return net.IP(raw).String(), int(port), true
	default:
		return "", 0, false
	}
}
