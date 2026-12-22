// Package repoint implements signed Brain re-point for the Go agent.
//
// The old Brain signs a canonical text payload with its Ed25519 manifest key.
// The agent verifies it with its pinned AEGIS_MANIFEST_PUBKEY, stages
// repoint.pending.json, and on restart switches to the new Brain and re-enrolls
// with a host-bound single-use token. No token is carried in the signed payload.
package repoint

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	Action        = "REPOINT_BRAIN"
	MessagePrefix = "aegis-repoint-v1"
	FilePrefix    = MessagePrefix
	PendingFile   = "repoint.pending.json"
	StateFile     = "repoint.state.json"

	MaxValidity = 24 * time.Hour
	ClockSkew   = 5 * time.Minute
)

// Payload is the signed re-point command. Field order here is also the
// canonical wire order; BuildMessage and ParseMessage must stay identical to
// aegis-brain/app/api/v1/repoint.py::build_repoint_message.
type Payload struct {
	Action            string
	RequestID         string
	AgentID           string
	Hostname          string
	CurrentBrainURL   string
	NewBrainURL       string
	NewManifestPubKey string
	IssuedAt          string
	ExpiresAt         string
	Nonce             string
}

// Record is the private on-disk envelope (pending or applied state).
type Record struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	SignedBy  string `json:"signed_by,omitempty"`
	StagedAt  string `json:"staged_at,omitempty"`
	AppliedAt string `json:"applied_at,omitempty"`
}

func validateValue(name, value string, allowEmpty bool) error {
	if !allowEmpty && strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s mancante", name)
	}
	if len(value) > 2048 {
		return fmt.Errorf("%s troppo lungo", name)
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("%s contiene caratteri di controllo", name)
	}
	return nil
}

func validateHTTPSURL(name, raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("%s non valido", name)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s non valido: %w", name, err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("%s deve usare https:// con host valido", name)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s non puo' contenere credenziali, query o fragment", name)
	}
	if raw != strings.TrimRight(raw, "/") {
		return fmt.Errorf("%s non deve terminare con /", name)
	}
	return nil
}

func parsePublicKey(raw string) (ed25519.PublicKey, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key")
	}
	return ed25519.PublicKey(decoded), nil
}

// BuildMessage validates and returns the canonical signed text.
func BuildMessage(p Payload) (string, error) {
	if p.Action != Action {
		return "", fmt.Errorf("azione repoint non valida: %q", p.Action)
	}
	if err := validateValue("request_id", p.RequestID, false); err != nil {
		return "", err
	}
	for _, ch := range p.RequestID {
		if ch < '0' || ch > '9' {
			return "", fmt.Errorf("request_id non valido")
		}
	}
	if err := validateValue("agent_id", p.AgentID, false); err != nil {
		return "", err
	}
	if err := validateValue("hostname", p.Hostname, true); err != nil {
		return "", err
	}
	if err := validateHTTPSURL("current_brain_url", p.CurrentBrainURL); err != nil {
		return "", err
	}
	if err := validateHTTPSURL("new_brain_url", p.NewBrainURL); err != nil {
		return "", err
	}
	if p.NewManifestPubKey != "" {
		if _, err := parsePublicKey(p.NewManifestPubKey); err != nil {
			return "", fmt.Errorf("new_manifest_pubkey non valida: %w", err)
		}
		if err := validateValue("new_manifest_pubkey", p.NewManifestPubKey, false); err != nil {
			return "", err
		}
	}
	if err := validateValue("issued_at", p.IssuedAt, false); err != nil {
		return "", err
	}
	if err := validateValue("expires_at", p.ExpiresAt, false); err != nil {
		return "", err
	}
	if err := validateValue("nonce", p.Nonce, false); err != nil {
		return "", err
	}
	if strings.ContainsAny(p.Nonce, " \t") {
		return "", fmt.Errorf("nonce non valido")
	}
	issued, err := time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil {
		return "", fmt.Errorf("issued_at non valido: %w", err)
	}
	expires, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		return "", fmt.Errorf("expires_at non valido: %w", err)
	}
	if !expires.After(issued) {
		return "", fmt.Errorf("expires_at deve essere successivo a issued_at")
	}
	if expires.Sub(issued) > MaxValidity {
		return "", fmt.Errorf("finestra di validita' repoint troppo lunga")
	}
	lines := []string{
		MessagePrefix,
		"action=" + p.Action,
		"request_id=" + p.RequestID,
		"agent_id=" + p.AgentID,
		"hostname=" + p.Hostname,
		"current_brain_url=" + p.CurrentBrainURL,
		"new_brain_url=" + p.NewBrainURL,
		"new_manifest_pubkey=" + p.NewManifestPubKey,
		"issued_at=" + p.IssuedAt,
		"expires_at=" + p.ExpiresAt,
		"nonce=" + p.Nonce,
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// ParseMessage strictly parses a canonical message (no JSON canonicalization
// ambiguity across languages).
func ParseMessage(raw string) (Payload, error) {
	if raw == "" || !strings.HasSuffix(raw, "\n") || strings.Contains(raw, "\r") || strings.Contains(raw, "\x00") {
		return Payload{}, fmt.Errorf("payload repoint non canonico")
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if len(lines) != 11 || lines[0] != MessagePrefix {
		return Payload{}, fmt.Errorf("intestazione repoint non valida")
	}
	names := []string{
		"action", "request_id", "agent_id", "hostname", "current_brain_url",
		"new_brain_url", "new_manifest_pubkey", "issued_at", "expires_at", "nonce",
	}
	values := make(map[string]string, len(names))
	for i, name := range names {
		key, value, ok := strings.Cut(lines[i+1], "=")
		if !ok || key != name {
			return Payload{}, fmt.Errorf("campo repoint mancante o fuori ordine: %s", name)
		}
		values[name] = value
	}
	p := Payload{
		Action:            values["action"],
		RequestID:         values["request_id"],
		AgentID:           values["agent_id"],
		Hostname:          values["hostname"],
		CurrentBrainURL:   values["current_brain_url"],
		NewBrainURL:       values["new_brain_url"],
		NewManifestPubKey: values["new_manifest_pubkey"],
		IssuedAt:          values["issued_at"],
		ExpiresAt:         values["expires_at"],
		Nonce:             values["nonce"],
	}
	canonical, err := BuildMessage(p)
	if err != nil {
		return Payload{}, err
	}
	if canonical != raw {
		return Payload{}, fmt.Errorf("payload repoint non canonico")
	}
	return p, nil
}

// VerifySignature checks the Ed25519 signature over the exact message bytes.
func VerifySignature(raw, signatureHex, pubkeyB64 string) error {
	if strings.TrimSpace(raw) == "" || strings.TrimSpace(signatureHex) == "" || strings.TrimSpace(pubkeyB64) == "" {
		return fmt.Errorf("payload, firma o chiave mancanti")
	}
	pub, err := parsePublicKey(pubkeyB64)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(strings.TrimSpace(signatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid Ed25519 signature")
	}
	if !ed25519.Verify(pub, []byte(raw), sig) {
		return fmt.Errorf("invalid Ed25519 repoint signature")
	}
	return nil
}

// VerifyAndParse checks signature, canonical format, validity window and
// returns the parsed payload.
func VerifyAndParse(raw, signatureHex, pubkeyB64 string, now time.Time) (Payload, error) {
	p, err := ParseMessage(raw)
	if err != nil {
		return Payload{}, err
	}
	if err := VerifySignature(raw, signatureHex, pubkeyB64); err != nil {
		return Payload{}, err
	}
	issued, _ := time.Parse(time.RFC3339, p.IssuedAt)
	expires, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	now = now.UTC()
	if now.After(expires) {
		return Payload{}, fmt.Errorf("comando repoint scaduto")
	}
	if issued.After(now.Add(ClockSkew)) {
		return Payload{}, fmt.Errorf("comando repoint non ancora valido")
	}
	return p, nil
}

// LoadRecord reads a pending/state record. exists=false means the file is absent.
func LoadRecord(path string) (Record, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Record{}, false, nil
		}
		return Record{}, false, fmt.Errorf("repoint record %s non leggibile: %w", path, err)
	}
	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		return Record{}, false, fmt.Errorf("repoint record %s corrotto: %w", path, err)
	}
	if strings.TrimSpace(rec.Payload) == "" || strings.TrimSpace(rec.Signature) == "" {
		return Record{}, false, fmt.Errorf("repoint record %s incompleto", path)
	}
	return rec, true, nil
}

// WriteRecord writes a private (0600) JSON record atomically.
func WriteRecord(path string, rec Record) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("creazione directory repoint: %w", err)
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal repoint: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(parent, ".repoint-*.tmp")
	if err != nil {
		return fmt.Errorf("creazione repoint temporaneo: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, os.ErrPermission) {
		cleanup()
		return fmt.Errorf("permessi repoint temporaneo: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("scrittura repoint: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync repoint: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("chiusura repoint: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			_ = os.Remove(tmpName)
			return fmt.Errorf("sostituzione repoint: %w", err)
		}
		if err := os.Rename(tmpName, path); err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("sostituzione repoint: %w", err)
		}
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

// Stage verifies the pending file format and writes repoint.pending.json under
// baseDir. A strictly newer signed payload replaces an older pending payload;
// re-delivery of the same payload is idempotent (changed=false).
func Stage(baseDir, raw, signatureHex string, now time.Time) (bool, error) {
	if strings.TrimSpace(baseDir) == "" {
		return false, fmt.Errorf("agent home mancante")
	}
	incoming, err := ParseMessage(raw)
	if err != nil {
		return false, err
	}
	path := filepath.Join(baseDir, PendingFile)
	existing, ok, err := LoadRecord(path)
	if err != nil {
		return false, err
	}
	if ok {
		if existing.Payload == raw && existing.Signature == signatureHex {
			return false, nil
		}
		old, err := ParseMessage(existing.Payload)
		if err != nil {
			return false, fmt.Errorf("pending repoint esistente corrotto: %w", err)
		}
		newIssued, _ := time.Parse(time.RFC3339, incoming.IssuedAt)
		oldIssued, _ := time.Parse(time.RFC3339, old.IssuedAt)
		if !newIssued.After(oldIssued) {
			return false, fmt.Errorf("esiste gia' un repoint con issued_at uguale o piu' recente in attesa")
		}
		if incoming.Nonce == old.Nonce {
			return false, fmt.Errorf("nonce repoint in conflitto")
		}
	}
	rec := Record{
		Payload:   raw,
		Signature: signatureHex,
		StagedAt:  now.UTC().Format(time.RFC3339),
	}
	if err := WriteRecord(path, rec); err != nil {
		return false, err
	}
	return true, nil
}

// RemovePending removes repoint.pending.json after a successful apply.
func RemovePending(baseDir string) error {
	err := os.Remove(filepath.Join(baseDir, PendingFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// WriteState persists the applied signed record for config.Load on next boot.
func WriteState(baseDir, raw, signatureHex, signedBy string, now time.Time) error {
	rec := Record{
		Payload:   raw,
		Signature: signatureHex,
		SignedBy:  strings.TrimSpace(signedBy),
		AppliedAt: now.UTC().Format(time.RFC3339),
	}
	return WriteRecord(filepath.Join(baseDir, StateFile), rec)
}

// VerifyState loads and verifies the applied record against the pinned key.
// SignedBy is the previous trusted key, used as continuity fallback when the
// deployment updated AEGIS_MANIFEST_PUBKEY to the new Brain key after apply.
// The state file is 0600 under the agent home (root/SYSTEM only).
func VerifyState(path, pinnedPubKey string) (Payload, bool, error) {
	rec, ok, err := LoadRecord(path)
	if err != nil || !ok {
		return Payload{}, ok, err
	}
	p, err := ParseMessage(rec.Payload)
	if err != nil {
		return Payload{}, false, err
	}
	keys := make([]string, 0, 2)
	if k := strings.TrimSpace(pinnedPubKey); k != "" {
		keys = append(keys, k)
	}
	if k := strings.TrimSpace(rec.SignedBy); k != "" {
		duplicate := false
		for _, existing := range keys {
			if existing == k {
				duplicate = true
				break
			}
		}
		if !duplicate {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return Payload{}, false, fmt.Errorf("manifest public key is not configured")
	}
	for _, key := range keys {
		if VerifySignature(rec.Payload, rec.Signature, key) == nil {
			return p, true, nil
		}
	}
	return Payload{}, false, fmt.Errorf("repoint state signature is invalid")
}
