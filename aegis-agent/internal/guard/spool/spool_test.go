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

func TestSpoolAppendBatchAndPartialFull(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	s, err := New(path, "secret", 4096)
	if err != nil {
		t.Fatal(err)
	}
	payloads := [][]byte{[]byte("one"), []byte("two"), []byte("three")}
	n, err := s.AppendBatch(payloads)
	if err != nil || n != len(payloads) {
		t.Fatalf("AppendBatch = %d, %v", n, err)
	}
	got, err := s.ReadAll()
	if err != nil || len(got) != len(payloads) {
		t.Fatalf("ReadAll = %q, %v", got, err)
	}
	for i := range payloads {
		if !bytes.Equal(got[i], payloads[i]) {
			t.Fatalf("record %d = %q, want %q", i, got[i], payloads[i])
		}
	}
	// A batch that crosses the cap appends the fitting prefix and reports
	// ErrFull for the rest without leaving a partial record behind.
	big := bytes.Repeat([]byte("x"), 1500)
	n, err = s.AppendBatch([][]byte{big, big, big})
	if !errors.Is(err, ErrFull) || n < 1 || n >= 3 {
		t.Fatalf("partial AppendBatch = %d, %v; want 1..2 and ErrFull", n, err)
	}
	got, err = s.ReadAll()
	if err != nil || len(got) != len(payloads)+n {
		t.Fatalf("after partial batch ReadAll count = %d, err=%v, want %d", len(got), err, len(payloads)+n)
	}
}

func TestSpoolRotateKeyOldNewAndFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	old, err := New(path, "old-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	payloads := [][]byte{[]byte(`{"a":1}`), []byte(`{"b":"due"}`)}
	for _, payload := range payloads {
		if err := old.Append(payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.RotateKey(""); err == nil {
		t.Fatal("empty rotation secret accepted")
	}
	if got, err := New(path, "old-secret", 1<<20); err != nil || len(mustReadAll(t, got)) != len(payloads) {
		t.Fatalf("failed rotation changed old spool: err=%v", err)
	}
	if err := old.RotateKey("new-secret"); err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	got, err := old.ReadAll()
	if err != nil || len(got) != len(payloads) {
		t.Fatalf("same instance after rotate = %q, %v", got, err)
	}
	newSpool, err := New(path, "new-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	gotNew, err := newSpool.ReadAll()
	if err != nil || len(gotNew) != len(payloads) {
		t.Fatalf("new key cannot read rotated spool: %q, %v", gotNew, err)
	}
	for i := range payloads {
		if !bytes.Equal(gotNew[i], payloads[i]) {
			t.Fatalf("rotated record %d = %q, want %q", i, gotNew[i], payloads[i])
		}
	}
	oldView, err := New(path, "old-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldView.ReadAll(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("old key still reads rotated spool: %v, want ErrCorrupt", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`{"a":1}`)) || bytes.Contains(raw, []byte(`{"b":"due"}`)) {
		t.Fatal("rotated spool contains plaintext payload")
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("rotation left temp file: %v", err)
	}
}

func TestSpoolRotateKeyWrongKeyOrCorruptFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	owner, err := New(path, "owner-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Append([]byte("keep-me")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := New(path, "wrong-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.RotateKey("new-secret"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong old key rotation = %v, want ErrCorrupt", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed rotation modified the spool file")
	}
	got, err := owner.ReadAll()
	if err != nil || len(got) != 1 || string(got[0]) != "keep-me" {
		t.Fatalf("spool not preserved after wrong-key failure: %q, %v", got, err)
	}

	// Corrupt the recorded ciphertext; rotation must leave the bytes untouched.
	tampered := append([]byte(nil), before...)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := owner.RotateKey("new-secret"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt spool rotation = %v, want ErrCorrupt", err)
	}
	still, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tampered, still) {
		t.Fatal("failed corrupt rotation modified the spool file")
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("failed rotation left temp file: %v", err)
	}
}

func mustReadAll(t *testing.T, s *Spool) [][]byte {
	t.Helper()
	got, err := s.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return got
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
