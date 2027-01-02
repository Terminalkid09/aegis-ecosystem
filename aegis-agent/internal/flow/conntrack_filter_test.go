//go:build linux

package flow

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"golang.org/x/sys/unix"
)

// Real ctnetlink messages captured from kernel 6.6 in a disposable netns:
// SYN_SENT create, ESTABLISHED update, CLOSE update and DESTROY (state CLOSE).
var (
	fixtureSynSent     = "c4000000000100060000000000000000020000003400018014000180080001007f000001080002007f0000011c000280050001000600000006000200a372000006000300a79900003400028014000180080001007f000001080002007f0000011c000280050001000600000006000200a799000006000300a372000008000c00c2bf42f208000300000000080800070000000078300004802c00018005000100010000000500020007000000050003000000000006000400030000000600050000000000"
	fixtureEstablished = "c4000000000100000000000000000000020000003400018014000180080001007f000001080002007f0000011c000280050001000600000006000200a374000006000300a79900003400028014000180080001007f000001080002007f0000011c000280050001000600000006000200a799000006000300a374000008000c00c736fc95080003000000000e0800070000069780300004802c00018005000100030000000500020007000000050003000700000006000400230000000600050023000000"
	fixtureClose       = "c4000000000100000000000000000000020000003400018014000180080001007f000001080002007f0000011c000280050001000600000006000200a398000006000300a79900003400028014000180080001007f000001080002007f0000011c000280050001000600000006000200a799000006000300a398000008000c000d62b8fd080003000000000e0800070000000001300004802c00018005000100080000000500020007000000050003000700000006000400230000000600050023000000"
	fixtureDestroy     = "d4000000020100000000000000000000020000003400018014000180080001007f000001080002007f0000011c000280050001000600000006000200a9fe000006000300a79900003400028014000180080001007f000001080002007f0000011c000280050001000600000006000200a799000006000300a9fe000008000c0023f4690d080003000000020e1c0009800c00010000000000000000050c000200000000000000014c1c000a800c00010000000000000000030c00020000000000000000e4100004800c0001800500010008000000"
)

func decodeFixture(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("fixture hex: %v", err)
	}
	return b
}

// runClassicBPF executes the subset of classic BPF instructions used by
// conntrackEventFilter against one packet. Non-zero A at RET means accept.
func runClassicBPF(prog []unix.SockFilter, pkt []byte) bool {
	var a uint32
	for pc := 0; pc < len(prog); {
		ins := prog[pc]
		switch ins.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_LEN:
			a = uint32(len(pkt))
		case unix.BPF_LD | unix.BPF_B | unix.BPF_ABS:
			if int(ins.K)+1 > len(pkt) {
				return false
			}
			a = uint32(pkt[ins.K])
		case unix.BPF_LD | unix.BPF_H | unix.BPF_ABS:
			if int(ins.K)+2 > len(pkt) {
				return false
			}
			a = uint32(binary.BigEndian.Uint16(pkt[ins.K : ins.K+2]))
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if a == ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
			continue
		case unix.BPF_JMP | unix.BPF_JA:
			pc += 1 + int(ins.K)
			continue
		case unix.BPF_RET | unix.BPF_K:
			return ins.K != 0
		default:
			return false
		}
		pc++
	}
	return false
}

func TestConntrackEventFilterTemplates(t *testing.T) {
	synSent := decodeFixture(t, fixtureSynSent)
	established := decodeFixture(t, fixtureEstablished)
	closeMsg := decodeFixture(t, fixtureClose)
	destroy := decodeFixture(t, fixtureDestroy)
	mutated196 := append([]byte(nil), established...)
	mutated196[20] ^= 0xff
	mutated212 := append([]byte(nil), destroy...)
	mutated212[124] ^= 0xff
	destroyTimeWait := append([]byte(nil), destroy...)
	destroyTimeWait[208] = tcpConntrackTimeWait
	synRecv := setTCPState(t, established, tcpConntrackSynRecv)
	for _, tc := range []struct {
		name       string
		aggressive bool
		msg        []byte
		accept     bool
	}{
		{"conservative-syn-sent", false, synSent, true},
		{"conservative-syn-recv", false, synRecv, false},
		{"conservative-established", false, established, true},
		{"conservative-close", false, closeMsg, true},
		{"conservative-destroy-close", false, destroy, false},
		{"conservative-destroy-timewait", false, destroyTimeWait, false},
		{"conservative-mutated196", false, mutated196, true},
		{"conservative-mutated212", false, mutated212, true},
		{"aggressive-syn-sent", true, synSent, true},
		{"aggressive-syn-recv", true, synRecv, false},
		{"aggressive-established", true, established, false},
		{"aggressive-close", true, closeMsg, true},
		{"aggressive-destroy-close", true, destroy, false},
		{"aggressive-mutated196", true, mutated196, true},
		{"aggressive-mutated212", true, mutated212, true},
		{"unknown-length", true, synSent[:100], true},
	} {
		prog := conntrackEventFilter(tc.aggressive)
		if got := runClassicBPF(prog, tc.msg); got != tc.accept {
			t.Errorf("%s: accept=%v, want %v", tc.name, got, tc.accept)
		}
	}
}

func setTCPState(t *testing.T, msg []byte, state int) []byte {
	t.Helper()
	out := append([]byte(nil), msg...)
	if len(out) == 196 {
		out[160] = byte(state)
	} else {
		out[208] = byte(state)
	}
	return out
}

func TestConntrackFastFixtures(t *testing.T) {
	var cache ipCache
	cases := []struct {
		name      string
		hex       string
		state     string
		close     bool
		closeOnly bool
		bytes     int64
		packets   int64
	}{
		{"syn-sent", fixtureSynSent, StateNew, false, false, 0, 0},
		{"established", fixtureEstablished, StateEstablished, false, false, 0, 0},
		{"close", fixtureClose, StateClosed, true, true, 0, 0},
		{"destroy", fixtureDestroy, StateClosed, true, true, 560, 8},
	}
	for _, tc := range cases {
		msg := decodeFixture(t, tc.hex)
		rec, ok := parseConntrackMessage(msg, &cache)
		if !ok {
			t.Fatalf("%s: parser rejected fixture", tc.name)
		}
		if rec.Proto != "tcp" || rec.SrcIP != "127.0.0.1" || rec.DstIP != "127.0.0.1" {
			t.Fatalf("%s: tuple = %+v", tc.name, rec)
		}
		if rec.SrcPort <= 0 || rec.DstPort <= 0 {
			t.Fatalf("%s: ports = %d/%d", tc.name, rec.SrcPort, rec.DstPort)
		}
		if rec.State != tc.state || rec.CloseSeen != tc.close || rec.closeOnly != tc.closeOnly {
			t.Fatalf("%s: state/close = %q/%v/%v, want %q/%v/%v", tc.name, rec.State, rec.CloseSeen, rec.closeOnly, tc.state, tc.close, tc.closeOnly)
		}
		if rec.Bytes != tc.bytes || rec.Packets != tc.packets {
			t.Fatalf("%s: counters = %d/%d, want %d/%d", tc.name, rec.Bytes, rec.Packets, tc.bytes, tc.packets)
		}
		if !rec.Valid() {
			t.Fatalf("%s: record failed Valid: %+v", tc.name, rec)
		}
	}
}

func TestConntrackGetRequestShape(t *testing.T) {
	tuple := flowKey{Proto: "tcp", SrcIP: "127.0.0.1", DstIP: "127.0.0.1", SrcPort: 40000, DstPort: 443}
	req := conntrackGetRequest(tuple, 7)
	if len(req) < 40 {
		t.Fatalf("GET request too short: %d", len(req))
	}
	if int(binary.LittleEndian.Uint32(req[0:4])) != len(req) {
		t.Fatalf("nlmsg length mismatch")
	}
	if binary.LittleEndian.Uint16(req[4:6]) != uint16(ctSubsystem<<8|ctMsgGet) {
		t.Fatalf("nlmsg type = %#x", binary.LittleEndian.Uint16(req[4:6]))
	}
	if binary.LittleEndian.Uint16(req[6:8]) != uint16(1) || binary.LittleEndian.Uint32(req[8:12]) != 7 {
		t.Fatalf("request flags/seq wrong")
	}
	if req[16] != nfgenAFInet {
		t.Fatalf("family = %d", req[16])
	}
	if conntrackGetRequest(flowKey{Proto: "icmp", SrcIP: "127.0.0.1", DstIP: "127.0.0.1"}, 1) != nil {
		t.Fatalf("icmp GET must be rejected")
	}
}

func TestConntrackGetV4BatchMatchesSingle(t *testing.T) {
	tuples := []flowKey{
		{Proto: "tcp", SrcIP: "192.168.10.20", DstIP: "203.0.113.7", SrcPort: 51234, DstPort: 443},
		{Proto: "udp", SrcIP: "10.0.0.5", DstIP: "198.51.100.53", SrcPort: 5353, DstPort: 53},
	}
	var buf []byte
	for i, tuple := range tuples {
		buf, _ = appendConntrackGetV4Request(buf, tuple, uint32(100+i))
	}
	if len(buf) != len(tuples)*72 {
		t.Fatalf("batched GET length = %d, want %d", len(buf), len(tuples)*72)
	}
	for i, tuple := range tuples {
		want := conntrackGetRequest(tuple, uint32(100+i))
		got := buf[i*72 : (i+1)*72]
		if !bytes.Equal(got, want) {
			t.Fatalf("tuple %d batched request differs from single request", i)
		}
	}
	if _, ok := appendConntrackGetV4Request(nil, flowKey{Proto: "tcp", SrcIP: "::1", DstIP: "::1", SrcPort: 1, DstPort: 2}, 1); ok {
		t.Fatalf("IPv6 tuple must use the generic GET path")
	}
}
