package monitor

import (
	"strings"
	"unicode/utf8"
)

// MaxCommandLineBytes is the declared cap for both command_line and
// command_line_raw. It matches the Brain's command_line max_length=4096, so a
// truncated line is still accepted whole. Truncation never splits a UTF-8
// rune. The original is kept in command_line_raw; command_line is the
// normalised form.
const MaxCommandLineBytes = 4096

// NormalizeCommandLine applies the declared normalisation rule:
//
//   - trim the ends;
//   - replace ASCII control characters with a space;
//   - collapse runs of whitespace outside double quotes to one space;
//   - strip a single pair of quotes that wraps the whole command line, but
//     only when the inner text contains no unescaped double quote;
//   - cap at MaxCommandLineBytes on a rune boundary.
//
// Whitespace inside quotes is preserved, so an argument that contains two
// spaces is not silently rewritten. The second return value reports whether
// the cap was applied.
func NormalizeCommandLine(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' && !hasUnescapedQuote(raw[1:len(raw)-1]) {
		raw = raw[1 : len(raw)-1]
	}
	var out strings.Builder
	out.Grow(len(raw))
	inQuotes := false
	pendingSpace := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '\\' && i+1 < len(raw) && raw[i+1] == '"':
			if pendingSpace && !inQuotes && out.Len() > 0 {
				out.WriteByte(' ')
			}
			pendingSpace = false
			out.WriteByte(c)
			out.WriteByte(raw[i+1])
			i++
		case c == '"':
			if pendingSpace && !inQuotes && out.Len() > 0 {
				out.WriteByte(' ')
			}
			pendingSpace = false
			inQuotes = !inQuotes
			out.WriteByte(c)
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c < 0x20:
			if inQuotes {
				out.WriteByte(' ')
				continue
			}
			pendingSpace = true
		default:
			if pendingSpace && out.Len() > 0 {
				out.WriteByte(' ')
			}
			pendingSpace = false
			out.WriteByte(c)
		}
	}
	normalized := strings.TrimSpace(out.String())
	if len(normalized) <= MaxCommandLineBytes {
		return normalized, false
	}
	return truncateUTF8(normalized, MaxCommandLineBytes), true
}

// CapCommandLine keeps the original command line for the second field, with
// the same byte cap as NormalizeCommandLine.
func CapCommandLine(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) <= MaxCommandLineBytes {
		return raw, false
	}
	return truncateUTF8(raw, MaxCommandLineBytes), true
}

func hasUnescapedQuote(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] != '"' {
			continue
		}
		if i == 0 || value[i-1] != '\\' {
			return true
		}
	}
	return false
}

func truncateUTF8(value string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(value) <= max {
		return value
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}
