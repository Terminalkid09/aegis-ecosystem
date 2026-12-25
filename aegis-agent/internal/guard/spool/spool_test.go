package spool

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSpoolRoundTripAndCorruptQuarantine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	s, err := New(path, "device-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	payloads := [][]byte{[]byte(`{"a":1}`), []byte(`{"b":"due"}`)}
	for _, payload := range payloads {
		if err := s.Append(payload); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(payloads) {
		t.Fatalf("got %d records, want %d", len(got), len(payloads))
	}
	for i := range got {
		if !bytes.Equal(got[i], payloads[i]) {
			t.Fatalf("record %d = %q, want %q", i, got[i], payloads[i])
		}
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	got, err = s.ReadAll()
	if err != nil || len(got) != 0 {
		t.Fatalf("after clear: %v %d", err, len(got))
	}
}

func TestSpoolRejectsMissingSecretAndFull(t *testing.T) {
	if _, err := New(filepath.Join(t.TempDir(), "x"), "", 100); err == nil {
		t.Fatal("expected missing secret error")
	}
	path := filepath.Join(t.TempDir(), "events.spool")
	s, err := New(path, "secret", 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(bytes.Repeat([]byte("x"), 30)); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(bytes.Repeat([]byte("x"), 30)); !errors.Is(err, ErrFull) {
		t.Fatalf("expected ErrFull, got %v", err)
	}
}

func TestSpoolReadFirstAndRemovePrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	s, err := New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var want [][]byte
	for i := 0; i < 5; i++ {
		payload := []byte(fmt.Sprintf(`{"n":%d}`, i))
		want = append(want, payload)
		if err := s.Append(payload); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.ReadFirst(2)
	if err != nil || len(first) != 2 || !bytes.Equal(first[0], want[0]) || !bytes.Equal(first[1], want[1]) {
		t.Fatalf("ReadFirst(2) = %q err=%v", first, err)
	}
	// A record appended after ReadFirst must survive RemovePrefix: replay
	// works on a snapshot head and must not overwrite concurrent appends.
	if err := s.Append([]byte(`{"n":"concurrent"}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePrefix(2); err != nil {
		t.Fatal(err)
	}
	remaining, err := s.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 4 {
		t.Fatalf("remaining = %d, want 4 (3 old + concurrent append)", len(remaining))
	}
	for i := 0; i < 3; i++ {
		if !bytes.Equal(remaining[i], want[i+2]) {
			t.Fatalf("remaining[%d] = %q, want %q", i, remaining[i], want[i+2])
		}
	}
	if string(remaining[3]) != `{"n":"concurrent"}` {
		t.Fatalf("concurrent append lost: %q", remaining[3])
	}
	if err := s.RemovePrefix(4); err != nil {
		t.Fatal(err)
	}
	remaining, err = s.ReadAll()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("after removing all: err=%v remaining=%q", err, remaining)
	}
}

func TestSpoolRemovePrefixRejectsCorruptOrShortFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	s, err := New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePrefix(2); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("RemovePrefix past EOF = %v, want ErrCorrupt", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data[:len(data)-2], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadFirst(1); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("ReadFirst on truncated record = %v, want ErrCorrupt", err)
	}
}

func TestSpoolCorruptRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	s, err := New(path, "secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xff
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadAll(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected corrupt, got %v", err)
	}
	if err := s.Quarantine(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".corrupt"); err != nil {
		t.Fatal(err)
	}
}
