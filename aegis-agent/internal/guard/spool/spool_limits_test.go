package spool

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSpoolDisabledMissingAndEmptyBatch(t *testing.T) {
	if _, err := New("", "secret", 1024); !errors.Is(err, ErrDisabled) {
		t.Fatalf("empty path error = %v, want ErrDisabled", err)
	}
	path := filepath.Join(t.TempDir(), "events.spool")
	s, err := New(path, "secret", 0)
	if err != nil {
		t.Fatal(err)
	}
	if s.maxBytes != DefaultMaxBytes {
		t.Fatalf("maxBytes = %d, want default %d", s.maxBytes, DefaultMaxBytes)
	}
	if n, err := s.AppendBatch(nil); err != nil || n != 0 {
		t.Fatalf("empty AppendBatch = %d, %v; want 0, nil", n, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("empty AppendBatch created spool file: %v", err)
	}
	tight, err := New(path, "secret", 32)
	if err != nil {
		t.Fatal(err)
	}
	n, err := tight.AppendBatch([][]byte{bytes.Repeat([]byte("x"), 64)})
	if !errors.Is(err, ErrFull) || n != 0 {
		t.Fatalf("oversized AppendBatch = %d, %v; want 0, ErrFull", n, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("rejected AppendBatch created spool file: %v", err)
	}
}

func TestSpoolRotateKeyMissingAndEmptyUpdatesKeyOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.spool")
	s, err := New(path, "old-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RotateKey("new-secret"); err != nil {
		t.Fatalf("missing spool RotateKey: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("missing spool rotation created a file: %v", err)
	}
	if err := s.Append([]byte("after-rotate")); err != nil {
		t.Fatal(err)
	}
	newSpool, err := New(path, "new-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	got, err := newSpool.ReadAll()
	if err != nil || len(got) != 1 || string(got[0]) != "after-rotate" {
		t.Fatalf("new key after missing rotation = %q, %v", got, err)
	}
	oldSpool, err := New(path, "old-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldSpool.ReadAll(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("old key still reads record written after rotation: %v", err)
	}

	emptyPath := filepath.Join(dir, "empty.spool")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	empty, err := New(emptyPath, "old-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := empty.RotateKey("new-secret"); err != nil {
		t.Fatalf("empty spool RotateKey: %v", err)
	}
	if info, err := os.Stat(emptyPath); err != nil || info.Size() != 0 {
		t.Fatalf("empty spool rotation changed file: info=%v err=%v", info, err)
	}
	if err := empty.Append([]byte("empty-rotated")); err != nil {
		t.Fatal(err)
	}
	check, err := New(emptyPath, "new-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := check.ReadAll(); err != nil || len(got) != 1 || string(got[0]) != "empty-rotated" {
		t.Fatalf("new key after empty rotation = %q, %v", got, err)
	}
}

func TestSpoolRotateKeyCapacityFailureFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	s, err := New(path, "old-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendBatch([][]byte{[]byte("one"), []byte("two")}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Same old key, but a cap smaller than the first re-encrypted record:
	// rotation must return ErrFull and preserve both file and active key.
	tight, err := New(path, "old-secret", 16)
	if err != nil {
		t.Fatal(err)
	}
	if err := tight.RotateKey("new-secret"); !errors.Is(err, ErrFull) {
		t.Fatalf("capacity-limited rotation = %v, want ErrFull", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed capacity rotation modified the spool file")
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("failed capacity rotation left temp file: %v", err)
	}
	oldView, err := New(path, "old-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := oldView.ReadAll(); err != nil || len(got) != 2 {
		t.Fatalf("old key unreadable after failed rotation: %q, %v", got, err)
	}
	newView, err := New(path, "new-secret", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newView.ReadAll(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("new key unexpectedly reads unrotated spool: %v", err)
	}
	// The active key of the tight spool must still be the old one.
	if !bytes.Equal(tight.key, deriveKey("old-secret")) {
		t.Fatal("failed rotation activated the new key")
	}
}

func TestSpoolReplaceOverCapPreservesExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.spool")
	s, err := New(path, "secret", 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append([]byte("keep")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Replace([][]byte{bytes.Repeat([]byte("x"), 200)}); !errors.Is(err, ErrFull) {
		t.Fatalf("over-cap Replace = %v, want ErrFull", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("over-cap Replace modified the existing spool")
	}
	if got, err := s.ReadAll(); err != nil || len(got) != 1 || string(got[0]) != "keep" {
		t.Fatalf("existing spool after failed Replace = %q, %v", got, err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("failed Replace left temp file: %v", err)
	}
}
