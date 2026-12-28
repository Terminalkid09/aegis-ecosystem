package etw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFileSHA256(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helper.exe")
	content := []byte("aegis-etw-test")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	if want := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("digest = %q, want %q", got, want)
	}
}

func TestSourceAvailableReportsEveryFailureReason(t *testing.T) {
	ctx := context.Background()
	if ok, why := New("a", "Windows", "1", false, "", false).Available(ctx); ok || why != "disabled" {
		t.Fatalf("disabled = %v/%q", ok, why)
	}
	missing := filepath.Join(t.TempDir(), "absent.exe")
	if runtime.GOOS != "windows" {
		if ok, why := New("a", runtime.GOOS, "1", true, missing, false).Available(ctx); ok || why != "not-windows" {
			t.Fatalf("non-windows = %v/%q", ok, why)
		}
		return
	}
	if ok, why := New("a", "Windows", "1", true, "bin\\aegis-etw.exe", true).Available(ctx); ok || why != "relative-path" {
		t.Fatalf("relative path = %v/%q", ok, why)
	}
	if ok, why := New("a", "Windows", "1", true, missing, true).Available(ctx); ok || why != "binary-missing" {
		t.Fatalf("missing binary = %v/%q", ok, why)
	}
	path := filepath.Join(t.TempDir(), "aegis-etw.exe")
	content := []byte("helper")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	if ok, why := New("a", "Windows", "1", true, path, true).Available(ctx); ok || why != "unsigned-without-pin" {
		t.Fatalf("unsigned without pin = %v/%q", ok, why)
	}
	if ok, why := New("a", "Windows", "1", true, path, true, "deadbeef").Available(ctx); ok || why != "hash-mismatch" {
		t.Fatalf("hash mismatch = %v/%q", ok, why)
	}
	if ok, why := New("a", "Windows", "1", true, path, true, digest).Available(ctx); !ok || why != "" {
		t.Fatalf("matching pin = %v/%q", ok, why)
	}
}
