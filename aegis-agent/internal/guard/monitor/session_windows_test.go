//go:build windows

package monitor

import (
	"os"
	"strconv"
	"testing"
)

func TestSessionIDCurrentProcess(t *testing.T) {
	got := sessionID(int32(os.Getpid()))
	if got == "unknown" || got == "" {
		t.Fatalf("session id = %q", got)
	}
	if _, err := strconv.Atoi(got); err != nil {
		t.Fatalf("session id is not numeric: %q", got)
	}
}
