package flow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTailResolverLogSkipsOversizedLineAndParsesFollowingLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.log")
	line1 := "dnsmasq[1]: query[A] first.example from 192.168.1.10\n"
	oversized := "dnsmasq[1]: query[A] oversized.example from 192.168.1.50 " +
		strings.Repeat("x", ResolverLogMaxLineBytes) + "\n"
	line2 := "dnsmasq[1]: query[AAAA] second.example from 192.168.1.20\n"
	if err := os.WriteFile(path, []byte(line1+oversized+line2), 0o600); err != nil {
		t.Fatal(err)
	}
	var state ResolverLogState
	queries, skipped, err := TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 1 {
		t.Fatalf("skipped = %d, want 1 oversized line", skipped)
	}
	if len(queries) != 2 {
		t.Fatalf("queries = %+v, want first and second", queries)
	}
	if queries[0].Qname != "first.example" || queries[0].ClientIP != "192.168.1.10" ||
		queries[1].Qname != "second.example" || queries[1].ClientIP != "192.168.1.20" {
		t.Fatalf("queries = %+v", queries)
	}
	if state.Offset() <= 0 {
		t.Fatalf("offset did not advance past complete lines: %d", state.Offset())
	}
	again, skipped, err := TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 || skipped != 0 {
		t.Fatalf("unchanged file replayed records: queries=%+v skipped=%d", again, skipped)
	}
}

func TestTailResolverLogWaitsForCompleteLineWithoutDuplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.log")
	complete := "dnsmasq[1]: query[A] one.example from 192.168.1.10\n"
	partial := "dnsmasq[1]: query[A] two.example"
	if err := os.WriteFile(path, []byte(complete+partial), 0o600); err != nil {
		t.Fatal(err)
	}
	var state ResolverLogState
	queries, skipped, err := TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 0 || len(queries) != 1 || queries[0].Qname != "one.example" {
		t.Fatalf("first poll queries=%+v skipped=%d, want only one complete line", queries, skipped)
	}
	offsetAfterComplete := state.Offset()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(" from 192.168.1.20\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	queries, skipped, err = TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 0 || len(queries) != 1 || queries[0].Qname != "two.example" ||
		queries[0].ClientIP != "192.168.1.20" {
		t.Fatalf("second poll queries=%+v skipped=%d, want completed second line", queries, skipped)
	}
	if state.Offset() <= offsetAfterComplete {
		t.Fatalf("offset did not advance after completed line: before=%d after=%d", offsetAfterComplete, state.Offset())
	}
	queries, _, err = TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 0 {
		t.Fatalf("duplicate queries after completion: %+v", queries)
	}
}

func TestTailResolverLogOversizedPartialLineStaysUnconsumedUntilNewline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.log")
	oversized := strings.Repeat("x", ResolverLogMaxLineBytes+32)
	if err := os.WriteFile(path, []byte(oversized), 0o600); err != nil {
		t.Fatal(err)
	}
	var state ResolverLogState
	queries, skipped, err := TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 0 || skipped != 0 || state.Offset() != 0 {
		t.Fatalf("partial oversized line consumed before newline: queries=%+v skipped=%d offset=%d",
			queries, skipped, state.Offset())
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\ndnsmasq[1]: query[A] after.example from 10.0.0.5\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	queries, skipped, err = TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 1 || len(queries) != 1 || queries[0].Qname != "after.example" ||
		queries[0].ClientIP != "10.0.0.5" {
		t.Fatalf("completed oversized line poll queries=%+v skipped=%d", queries, skipped)
	}
}

func TestTailResolverLogRotatesToLargerFileAndResetAfterTruncate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.log")
	var old strings.Builder
	for i := 0; i < 6; i++ {
		old.WriteString("dnsmasq[1]: query[A] old.example from 192.168.1.10\n")
	}
	if err := os.WriteFile(path, []byte(old.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var state ResolverLogState
	queries, _, err := TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 6 {
		t.Fatalf("initial queries = %d, want 6", len(queries))
	}
	oldOffset := state.Offset()
	if oldOffset <= 0 {
		t.Fatalf("old offset = %d", oldOffset)
	}

	// Rename the old file aside and create a new, larger file whose first query
	// lies before oldOffset. Without the file-identity check the cursor would
	// seek into padding and skip the new query.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	var next strings.Builder
	next.WriteString("dnsmasq[1]: query[A] rotated.example from 192.168.1.20\n")
	for int64(next.Len()) <= oldOffset+128 {
		next.WriteString("dnsmasq[1]: reply rotated.example is 192.0.2.1\n")
	}
	if err := os.WriteFile(path, []byte(next.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	queries, _, err = TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 1 || queries[0].Qname != "rotated.example" || queries[0].ClientIP != "192.168.1.20" {
		t.Fatalf("after rotation queries = %+v, want rotated.example", queries)
	}
	if state.Offset() <= oldOffset {
		t.Fatalf("offset did not advance in larger rotated file: old=%d new=%d", oldOffset, state.Offset())
	}

	// Same inode truncated in place: a cursor beyond the new size must reset.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	truncated := "dnsmasq[1]: query[A] truncated.example from 10.0.0.5\n"
	if err := os.WriteFile(path, []byte(truncated), 0o600); err != nil {
		t.Fatal(err)
	}
	queries, _, err = TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 1 || queries[0].Qname != "truncated.example" || queries[0].ClientIP != "10.0.0.5" {
		t.Fatalf("after truncate queries = %+v, want truncated.example", queries)
	}
}

func TestTailResolverLogMissingFileKeepsStateAndRecreatedFileResets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.log")
	if err := os.WriteFile(path, []byte("dnsmasq[1]: query[A] before.example from 192.168.1.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var state ResolverLogState
	queries, _, err := TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 1 || state.Offset() == 0 {
		t.Fatalf("initial poll queries=%+v offset=%d", queries, state.Offset())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	queries, skipped, err := TailResolverLog(path, &state)
	if err == nil {
		t.Fatal("missing file returned nil error")
	}
	if len(queries) != 0 || skipped != 0 {
		t.Fatalf("missing file returned queries=%+v skipped=%d", queries, skipped)
	}
	if err := os.WriteFile(path, []byte("dnsmasq[1]: query[A] recreated.example from 10.0.0.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	queries, _, err = TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 1 || queries[0].Qname != "recreated.example" || queries[0].ClientIP != "10.0.0.7" {
		t.Fatalf("recreated file queries = %+v, want recreated.example", queries)
	}
}

func TestTailResolverLogBoundsQueriesPerPollAndResumes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.log")
	var content strings.Builder
	total := ResolverLogMaxQueriesPerPoll + 3
	for i := 0; i < total; i++ {
		content.WriteString("dnsmasq[1]: query[A] batch.example from 192.168.1.10\n")
	}
	if err := os.WriteFile(path, []byte(content.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var state ResolverLogState
	queries, skipped, err := TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 0 || len(queries) != ResolverLogMaxQueriesPerPoll {
		t.Fatalf("first poll queries=%d skipped=%d, want %d", len(queries), skipped, ResolverLogMaxQueriesPerPoll)
	}
	if state.Offset() <= 0 || state.Offset() >= int64(content.Len()) {
		t.Fatalf("first poll offset = %d, want partial progress inside %d bytes", state.Offset(), content.Len())
	}
	queries, skipped, err = TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 0 || len(queries) != 3 {
		t.Fatalf("second poll queries=%d skipped=%d, want remaining 3", len(queries), skipped)
	}
	if state.Offset() != int64(content.Len()) {
		t.Fatalf("final offset = %d, want %d", state.Offset(), content.Len())
	}
	queries, _, err = TailResolverLog(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 0 {
		t.Fatalf("batch replayed records: %+v", queries)
	}
}

func TestTailResolverLogRejectsNilStateAndEmptyPath(t *testing.T) {
	if _, _, err := TailResolverLog("anything", nil); err == nil {
		t.Fatal("nil state accepted")
	}
	var state ResolverLogState
	if _, _, err := TailResolverLog("  ", &state); err == nil {
		t.Fatal("blank path accepted")
	}
	if state.Offset() != 0 {
		t.Fatalf("failed calls advanced offset to %d", state.Offset())
	}
}
