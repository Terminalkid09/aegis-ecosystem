//go:build linux

package monitor

import "testing"

func TestParseSessionID(t *testing.T) {
	if got := parseSessionID([]byte("1234\n")); got != "1234" {
		t.Fatalf("got %q", got)
	}
	for _, value := range []string{"", "abc", "-1", "12 34"} {
		if got := parseSessionID([]byte(value)); got != "unknown" {
			t.Fatalf("%q -> %q, want unknown", value, got)
		}
	}
}
