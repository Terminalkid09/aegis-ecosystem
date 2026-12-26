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
