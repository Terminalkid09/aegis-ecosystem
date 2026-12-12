package monitor

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/platform"
)

const (
	// signatureTTL keeps the PowerShell cost out of a burst that starts the
	// same binary many times. It is advisory telemetry, never an allow/deny
	// decision, so a replaced file at the same path can stay stale for one
	// TTL; the hash in file_hash still describes the bytes that were hashed.
	signatureTTL = 10 * time.Minute
	signatureMax = 512
	// signatureTimeout bounds one lookup so a stuck PowerShell cannot delay
	// the rest of the snapshot for the runner's default 20 s.
	signatureTimeout = 5 * time.Second
)

type signatureEntry struct {
	signature string
	publisher string
	at        time.Time
}

var signatureCache = struct {
	sync.Mutex
	entries map[string]signatureEntry
}{entries: make(map[string]signatureEntry)}

// signatureFor returns the Authenticode state for a path. "unknown" is a
// value: it covers a non-Windows host, a path that could not be read, and a
// process that exited before the lookup. The publisher is empty unless the
// binary is trusted.
func signatureFor(path string) (string, string) {
	path = strings.TrimSpace(path)
	if runtime.GOOS != "windows" || path == "" {
		return "unknown", ""
	}
	now := time.Now()
	signatureCache.Lock()
	if entry, ok := signatureCache.entries[path]; ok && now.Sub(entry.at) < signatureTTL {
		signatureCache.Unlock()
		return entry.signature, entry.publisher
	}
	signatureCache.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), signatureTimeout)
	defer cancel()
	result, err := platform.Authenticode(ctx, platform.ExecRunner{}, path)
	if err != nil {
		return "unknown", ""
	}
	signature, publisher := parseSignature(result)
	signatureCache.Lock()
	if len(signatureCache.entries) >= signatureMax {
		signatureCache.entries = make(map[string]signatureEntry, signatureMax)
	}
	signatureCache.entries[path] = signatureEntry{signature: signature, publisher: publisher, at: now}
	signatureCache.Unlock()
	return signature, publisher
}

func parseSignature(result platform.AuthResult) (string, string) {
	if result.Signed {
		return "authenticode-trusted", result.Publisher
	}
	status := strings.TrimSpace(result.Status)
	switch {
	case strings.EqualFold(status, "NotSigned"):
		return "unsigned:not-signed", ""
	case status == "", strings.EqualFold(status, "Unknown"),
		strings.EqualFold(status, "NotFound"), strings.EqualFold(status, "not-windows"):
		return "unknown", ""
	default:
		return "invalid:" + status, ""
	}
}
