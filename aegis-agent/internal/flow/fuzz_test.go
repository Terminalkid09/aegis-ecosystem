package flow

import (
	"encoding/binary"
	"strings"
	"testing"
)

func FuzzParseConntrackMessage(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(buildConntrackMsg())
	f.Add(wrapConntrackMsg(nfgenAFInet, ctMsgNew, []byte{4, 0, 1, 0, 0xff}))
	f.Add(wrapConntrackMsg(nfgenAFInet6, ctMsgDelete, nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		rec, ok := ParseConntrackMessage(data)
		if !ok {
			return
		}
		if !rec.Valid() {
			t.Fatalf("accepted invalid record: %+v", rec)
		}
		if rec.Bytes < 0 || rec.Packets < 0 {
			t.Fatalf("accepted negative counters: %+v", rec)
		}
		if rec.Proto == "icmp" && (rec.SrcPort != 0 || rec.DstPort != 0) {
			t.Fatalf("accepted ICMP ports: %+v", rec)
		}
	})
}

func FuzzParseTCPTables(f *testing.F) {
	any4 := []byte{0, 0, 0, 0}
	lan := []byte{192, 168, 1, 10}
	remote := []byte{203, 0, 113, 5}
	valid := tcpTableBytes(
		tcpRowBytes(2, any4, 80, any4, 0, 10),
		tcpRowBytes(5, lan, 80, remote, 50000, 11),
	)
	f.Add(valid)
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add(append([]byte{1, 0, 0, 0}, make([]byte, 10)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, recs := range [][]Record{ParseTCPTable(data), ParseTCP6Table(data)} {
			for _, rec := range recs {
				if !rec.Valid() {
					t.Fatalf("accepted invalid TCP record: %+v", rec)
				}
				if rec.OwnerPID < 0 {
					t.Fatalf("accepted negative owner PID: %+v", rec)
				}
			}
		}
	})
}

func FuzzDNSParsers(f *testing.F) {
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[2:4], 0x0100)
	binary.BigEndian.PutUint16(header[4:6], 1)
	query := append(header, 7)
	query = append(query, []byte("example")...)
	query = append(query, 3)
	query = append(query, []byte("com")...)
	query = append(query, 0, 0, 1, 0, 1)
	f.Add(query)
	f.Add([]byte("dnsmasq[1]: query[A] example.com from 192.168.1.10"))
	f.Add([]byte("dnsmasq[1]: query[A] " + strings.Repeat("a", 64) + ".com from not-an-ip"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if name, ok := ParseDNSQuestion(data); ok {
			if !validQnameText(name) || len(name) > maxDNSQnameLen {
				t.Fatalf("accepted invalid qname %q", name)
			}
		}
		if ip, q, ok := ParseResolverLogLine(string(data)); ok {
			if ip == "" || !validQnameText(q) || len(q) > maxDNSQnameLen {
				t.Fatalf("accepted invalid resolver pair ip=%q qname=%q", ip, q)
			}
		}
	})
}

func FuzzRecordValid(f *testing.F) {
	f.Add("tcp", "10.0.0.1", "203.0.113.10", "outbound", "proc", "established", 4000, 443, int64(500), int64(2))
	f.Add("icmp", "10.0.0.1", "203.0.113.10", "unknown", "af_packet", "established", 0, 0, int64(84), int64(1))
	f.Add("tcp", "fe80::1%eth0", "2001:db8::1", "sideways", "magic", "stale", 1, 65536, int64(-1), int64(-1))
	f.Fuzz(func(t *testing.T, proto, src, dst, dir, sensor, state string, sport, dport int, bytes, packets int64) {
		rec := Record{
			Proto: proto, SrcIP: src, DstIP: dst, Direction: dir, Sensor: sensor, State: state,
			SrcPort: sport, DstPort: dport, Bytes: bytes, Packets: packets,
		}
		got := rec.Valid()
		if !got {
			return
		}
		if bytes < 0 || packets < 0 || !validIP(src) || !validIP(dst) {
			t.Fatalf("accepted invalid base fields: %+v", rec)
		}
		switch proto {
		case "tcp", "udp":
			if sport <= 0 || sport > 65535 || dport <= 0 || dport > 65535 {
				t.Fatalf("accepted invalid ports: %+v", rec)
			}
		case "icmp":
			if sport != 0 || dport != 0 {
				t.Fatalf("accepted ICMP ports: %+v", rec)
			}
		default:
			t.Fatalf("accepted invalid proto: %+v", rec)
		}
		if dir != "" && !validDirection(dir) {
			t.Fatalf("accepted invalid direction: %+v", rec)
		}
		if sensor != "" && !validSensor(sensor) {
			t.Fatalf("accepted invalid sensor: %+v", rec)
		}
		if state != "" && !validState(state) {
			t.Fatalf("accepted invalid state: %+v", rec)
		}
	})
}
