package flow

import (
	"encoding/binary"
	"testing"
)

func TestParseTCPTableRejectsHugeOrTruncatedCount(t *testing.T) {
	huge := make([]byte, 4)
	binary.LittleEndian.PutUint32(huge, 0xFFFFFFFF)
	if recs := ParseTCPTable(huge); len(recs) != 0 {
		t.Fatalf("TCP huge count returned %d records", len(recs))
	}
	if recs := ParseTCP6Table(huge); len(recs) != 0 {
		t.Fatalf("TCP6 huge count returned %d records", len(recs))
	}
	truncated := make([]byte, 4+10)
	binary.LittleEndian.PutUint32(truncated, 1)
	if recs := ParseTCPTable(truncated); len(recs) != 0 {
		t.Fatalf("TCP truncated table returned %d records", len(recs))
	}
	if recs := ParseTCP6Table(truncated); len(recs) != 0 {
		t.Fatalf("TCP6 truncated table returned %d records", len(recs))
	}
}

func TestTCPTableClampsHugeCountAndSkipsUnknownStateAndWrongIPListener(t *testing.T) {
	any4 := []byte{0, 0, 0, 0}
	lan := []byte{192, 168, 1, 10}
	other := []byte{10, 0, 0, 5}
	remote := []byte{203, 0, 113, 5}
	buf := tcpTableBytes(
		tcpRowBytes(2, lan, 8080, any4, 0, 10),         // LISTEN on 192.168.1.10:8080
		tcpRowBytes(5, other, 8080, remote, 50000, 11), // same port, different local IP: outbound
		tcpRowBytes(5, lan, 8080, remote, 50001, 12),   // exact listener: inbound
		tcpRowBytes(13, lan, 40000, remote, 443, 0),    // unknown state: skipped
		tcpRowBytes(5, lan, 40001, remote, 443, 0xFFFFFFFF),
	)
	binary.LittleEndian.PutUint32(buf[0:4], 0xFFFFFFFF) // hostile count must clamp, never allocate huge
	recs := ParseTCPTable(buf)
	if len(recs) != 3 {
		t.Fatalf("records = %+v, want outbound cross-IP, exact inbound, bounded-PID row", recs)
	}
	if recs[0].SrcIP != "10.0.0.5" || recs[0].DstIP != "203.0.113.5" || recs[0].Direction != DirOutbound {
		t.Fatalf("cross-IP listener port mis-oriented row = %+v", recs[0])
	}
	if recs[1].SrcIP != "203.0.113.5" || recs[1].DstIP != "192.168.1.10" || recs[1].Direction != DirInbound {
		t.Fatalf("exact listener row = %+v", recs[1])
	}
	if recs[2].OwnerPID < 0 {
		t.Fatalf("owner PID overflowed to negative: %+v", recs[2])
	}
}
