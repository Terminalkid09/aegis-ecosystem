package monitor

import (
	"testing"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/platform"
)

func TestParseSignature(t *testing.T) {
	cases := []struct {
		name      string
		result    platform.AuthResult
		signature string
		publisher string
	}{
		{"trusted", platform.AuthResult{Signed: true, Publisher: "CN=Contoso", Status: "Valid"}, "authenticode-trusted", "CN=Contoso"},
		{"not signed", platform.AuthResult{Status: "NotSigned"}, "unsigned:not-signed", ""},
		{"unknown", platform.AuthResult{Status: "Unknown"}, "unknown", ""},
		{"missing", platform.AuthResult{Status: "NotFound"}, "unknown", ""},
		{"other os", platform.AuthResult{Status: "not-windows"}, "unknown", ""},
		{"invalid chain", platform.AuthResult{Status: "HashMismatch"}, "invalid:HashMismatch", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signature, publisher := parseSignature(tc.result)
			if signature != tc.signature || publisher != tc.publisher {
				t.Fatalf("got (%q, %q), want (%q, %q)", signature, publisher, tc.signature, tc.publisher)
			}
		})
	}
}

func TestSignatureForEmptyPathIsUnknown(t *testing.T) {
	signature, publisher := signatureFor("  ")
	if signature != "unknown" || publisher != "" {
		t.Fatalf("got (%q, %q)", signature, publisher)
	}
}
