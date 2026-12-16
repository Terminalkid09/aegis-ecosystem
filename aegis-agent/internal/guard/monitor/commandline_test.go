package monitor

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNormalizeCommandLine(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		want      string
		truncated bool
	}{
		{"empty", "", "", false},
		{"trim and collapse", "  cmd   /c \t whoami  ", "cmd /c whoami", false},
		{"strip whole-line quotes", `"C:\Program Files\app.exe"`, `C:\Program Files\app.exe`, false},
		{"keep quotes that are not the whole line", `"C:\Program Files\app.exe" -x  "a  b"`, `"C:\Program Files\app.exe" -x "a  b"`, false},
		{"keep escaped quote", `cmd /c "echo \"x\""`, `cmd /c "echo \"x\""`, false},
		{"control chars become spaces", "cmd\x00/c\r\nwhoami", "cmd /c whoami", false},
		{"single quoted segment keeps inner spaces", `tool -arg "a  b"`, `tool -arg "a  b"`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, truncated := NormalizeCommandLine(tc.raw)
			if got != tc.want {
				t.Fatalf("normalized = %q, want %q", got, tc.want)
			}
			if truncated != tc.truncated {
				t.Fatalf("truncated = %v, want %v", truncated, tc.truncated)
			}
		})
	}
}

func TestNormalizeCommandLineCapsOnRuneBoundary(t *testing.T) {
	raw := strings.Repeat("a", MaxCommandLineBytes-1) + "è" + "tail"
	got, truncated := NormalizeCommandLine(raw)
	if !truncated {
		t.Fatal("expected truncation")
	}
	if len(got) > MaxCommandLineBytes {
		t.Fatalf("len = %d, want <= %d", len(got), MaxCommandLineBytes)
	}
	if len(got) < MaxCommandLineBytes-3 {
		t.Fatalf("len = %d, cap lost too much", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatal("truncation split a UTF-8 rune")
	}
}

func TestCapCommandLineKeepsOriginal(t *testing.T) {
	raw := "  " + strings.Repeat("x", MaxCommandLineBytes+10) + "  "
	got, truncated := CapCommandLine(raw)
	if !truncated {
		t.Fatal("expected truncation")
	}
	if len(got) != MaxCommandLineBytes {
		t.Fatalf("len = %d, want %d", len(got), MaxCommandLineBytes)
	}
	short, truncated := CapCommandLine("  keep  ")
	if truncated || short != "keep" {
		t.Fatalf("short = %q truncated=%v", short, truncated)
	}
}
